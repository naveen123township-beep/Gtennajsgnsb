"""ESHU CODEX match runner.

Each signed-in member gets an independent runner thread with its own asyncio
loop and its own SQLite connection. Accounts are played concurrently up to a
configurable limit; every account is tracked individually:

    idle -> online (joined a match) -> idle ...
    login failures -> offline, retried with backoff (never auto-banned)
    one MajorLogin session is reused across matches until it expires/fails

The module reuses the CRAFTLAND wire protocol (parent folder) so the exact
same login / MATCH-START / UDP join flow is used as the CLI tools.
"""

import asyncio
import os
import queue
import random
import socket
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PARENT_DIR = BASE_DIR.parent
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))

from constants import (  # noqa: E402
    MATCH_OPCODE, PRELOAD_HEX, CONNECT_TIMEOUT, PRELOAD_WAIT, MATCH_WAIT,
    TCP_HEARTBEAT, ENTITY_WAIT, PING_INTERVAL, IDLE_INTERVAL,
    ACK_FORCE_AFTER, DEFAULT_MASK, PING_TICK_BASE,
)
from protocol import (  # noqa: E402
    login, tcp_frame, tcp_heartbeat, aes_enc, region_byte, FrameReader,
    parse_proto, _first, to_int, to_str, _resolve_mask, find_udp_server,
    pkt_hello, pkt_ack, pkt_auth3043, pkt_prepare447, pkt_join448, pkt_join_extra, pkt_ping, pkt_idle,
    decode_header, udp_dec, strip_tea_pad, parse_player_sync, resolve_host,
    _fv, _fb, _fs, send_workshop_api, send_workshop_like,
    build_match_start, parse_map_code,
)
from resilience import LOGIN_CIRCUIT  # noqa: E402
from proxy import open_tcp, open_udp  # noqa: E402
import schema as _schema  # noqa: E402

DB_PATH = Path(os.environ.get("JNL_DATA_DIR", str(BASE_DIR / "instance"))).expanduser() / "jnlnalso.db"
_SCHEMA_READY = False
MAX_ACCOUNTS = 5000
# Never auto-ban an uploaded ID. A temporary Garena block must not remove an
# account from every future session. Dead IDs are skipped only for the current
# session (see MAX_FAILS_PER_RUN below) and are retried on the next Start.
BAN_AFTER = 1000000
LOG_KEEP = 5000
# OAuth throttling (HTTP 429 error_too_many_requests): pace login starts and
# back off exponentially, shared by every bot of a runner. The pace starts
# fast and slows down automatically when Garena complains, so a fresh VPS IP
# can log in thousands of IDs instead of being stuck at 4 logins/second.
# Every value can be tuned from the .env file.
def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return float(default)


def _env_int(name: str, default: int) -> int:
    try:
        return int(float(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return int(default)


LOGIN_MIN_INTERVAL = max(0.05, _env_float("JNL_LOGIN_MIN_INTERVAL", 0.55))
LOGIN_START_INTERVAL = max(LOGIN_MIN_INTERVAL,
                           _env_float("JNL_LOGIN_START_INTERVAL", 0.90))
LOGIN_MAX_INTERVAL = max(LOGIN_START_INTERVAL,
                         _env_float("JNL_LOGIN_MAX_INTERVAL", 20.0))
# Cap parallel logins / UDP joins independently of the bot count.  Login HTTP
# is deliberately low-concurrency: OAuth throttles bursts per IP even when the
# match/UDP workers are thousands.
LOGIN_CONCURRENCY = max(1, _env_int("JNL_LOGIN_CONCURRENCY", 4))
JOIN_CONCURRENCY = max(1, _env_int("JNL_JOIN_CONCURRENCY", 800))
LOGIN_SPEEDUP_EVERY = max(10, _env_int("JNL_LOGIN_SPEEDUP_EVERY", 120))
LOGIN_BACKOFF_BASE = max(0.5, _env_float("JNL_LOGIN_BACKOFF_BASE", 5.0))
LOGIN_BACKOFF_MAX = max(LOGIN_BACKOFF_BASE,
                        _env_float("JNL_LOGIN_BACKOFF_MAX", 60.0))
LOGIN_RATE_RETRIES = 10
LIKE_CONCURRENCY = max(1, _env_int("JNL_LIKE_CONCURRENCY", 8))
# Reuse one MajorLogin session for multiple matches. Garena invalidates it
# eventually, so refresh after this many seconds or immediately on failure.
SESSION_TTL = 1800.0


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _open_db() -> sqlite3.Connection:
    global _SCHEMA_READY
    try:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    if not _SCHEMA_READY:
        try:
            _schema.ensure_schema(conn)
            _SCHEMA_READY = True
        except Exception:
            pass
    return conn


class StopRequested(Exception):
    pass


class LoginFailed(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        low = message.lower()
        self.ban_worthy = ("jwt" in low) or ("major" in low)


class RateLimited(LoginFailed):
    """OAuth is throttling this IP (HTTP 429 too_many_requests)."""

    def __init__(self, message: str):
        super().__init__(message)
        self.ban_worthy = False


def _is_rate_limit(message: str) -> bool:
    low = (message or "").lower()
    return ("429" in low or "too_many_requests" in low
            or "too many requests" in low)


_UPSTREAM_HINTS = (
    "http 500", "http 502", "http 503", "http 504", "internal server error",
    "bad gateway", "service unavailable", "gateway timeout",
    "timeout", "timed out", "connection reset", "connection aborted",
    "connection refused", "connection error", "remote end closed",
    "broken pipe", "temporarily unavailable",
)


def _is_upstream_error(message: str) -> bool:
    """True only for gateway/network outages - never for account-level
    failures (wrong password, JWT missing, account banned).

    HTTP 429 is an IP-wide rate limit handled by the login gate/backoff; it
    must not open the upstream circuit breaker (opening the breaker on 429
    just creates a second thundering-herd pause).
    """
    low = (message or "").lower()
    if _is_rate_limit(low):
        return False
    return any(hint in low for hint in _UPSTREAM_HINTS)


class Runner:
    def __init__(self, run_id: int, user_id: int, accounts: list, map_code: str,
                 match_time: float, delay: float, rounds: int, concurrency: int,
                 like_api_url: str = "", job_id: str | None = None,
                 points_target: int = 0):
        self.run_id = run_id
        self.user_id = user_id
        # Accept DB row dicts or plain (uid, password) tuples; never let a
        # malformed row crash a bot task.
        normalized = []
        for acc in accounts or []:
            if isinstance(acc, dict):
                normalized.append(dict(acc))
            elif isinstance(acc, (list, tuple)) and len(acc) >= 2:
                normalized.append({"uid": str(acc[0]), "password": str(acc[1])})
        self.accounts = normalized
        self.map_code = map_code
        self.match_time = match_time
        self.delay = delay
        self.rounds = rounds
        self.concurrency = max(1, min(100000, concurrency))
        self._accounts_lock = threading.RLock()
        self._loop = None
        self._sem = None
        self._tasks: list = []
        self._all_accounts_mode = False
        self._total_accounts = len(self.accounts)
        self.like_api_url = (like_api_url or os.environ.get("LIKE_API_URL")
                             or "SendWorkshopLike").strip()
        # Per-run task: stop after this many successful joins (0 = no target).
        self.points_target = max(0, int(points_target or 0))
        self.total_joins = 0
        self.completed_by_points = False
        # When the job came from the durable queue, terminal match_runs status
        # transitions are owned by the worker (fenced by worker_id+attempt).
        self.job_id = (job_id or "").strip() or None
        self._run_error = None
        self.likes_sent = 0
        self.raw_match_start = b""

        self.thread_stop = threading.Event()
        self.joined_uids = set()
        self._joined_once = set()
        self.finished = 0
        self._log_count = 0
        self._conn = None
        self._lock = threading.Lock()
        self._executor = None
        self._like_executor = None
        self._like_tasks = set()
        self._login_lock = None
        self._last_login_start = 0.0
        self._rate_until = 0.0
        self._rate_penalty = 0.0
        self._login_interval = LOGIN_START_INTERVAL
        self._login_ok = 0
        # Reused across rounds: uid -> login session dict.
        self._sessions = {}
        # Independent caps for parallel logins and handshakes (from .env).
        self._login_sem = asyncio.Semaphore(
            max(1, min(self.concurrency, LOGIN_CONCURRENCY)))
        self._join_sem = asyncio.Semaphore(
            max(1, min(self.concurrency, JOIN_CONCURRENCY)))
        self._last_rate_note = 0.0
        self._last_like_fail_log = 0.0
        # Non-blocking SQLite writer. The old engine wrote every join/status
        # from the asyncio thread; at 10k bots those commits blocked the event
        # loop for minutes and most UDP joins timed out.
        self._write_queue = queue.Queue(maxsize=100000)
        self._writer_stop = threading.Event()
        self._writer_thread = None
        # Failure backoff is capped and retries forever: accounts are never
        # dropped for the session. They keep re-joining until Stop.
        self._max_fails = max(5, min(10, int(rounds)))

    def _resolve_account_ids(self):
        """Fill missing DB row ids so status/match counters persist safely."""
        missing = [a for a in self.accounts if not a.get("id")]
        if not missing:
            return
        try:
            conn = self._db()
            for acc in missing:
                uid = str(acc.get("uid") or "").strip()
                if not uid:
                    continue
                row = conn.execute(
                    "SELECT id FROM bot_accounts WHERE user_id = ? AND uid = ?",
                    (self.user_id, uid)).fetchone()
                if row is not None:
                    acc["id"] = int(row[0])
                    acc.setdefault("matches_joined", 0)
                    acc.setdefault("fail_streak", 0)
        except sqlite3.Error:
            pass

    def add_accounts_live(self, accounts: list) -> int:
        """Attach newly uploaded accounts to an already-running session."""
        if self.stopped or not accounts:
            return 0
        rows = []
        for acc in accounts:
            if isinstance(acc, dict) and acc.get("id") and acc.get("uid"):
                rows.append(dict(acc))
        if not rows:
            return 0
        loop = self._loop
        if loop is None or loop.is_closed():
            return 0
        with self._accounts_lock:
            self.accounts.extend(rows)
            self._total_accounts = len(self.accounts)

        def _spawn():
            if self.stopped:
                return
            sem = self._sem
            if sem is None:
                return
            if self._all_accounts_mode:
                for _ in rows:
                    sem.release()
            for acc in rows:
                if self.stopped:
                    break
                task = asyncio.create_task(self._bot_loop(acc, sem))
                self._tasks.append(task)
            self._update_run(total_bots=self._total_accounts)

        try:
            loop.call_soon_threadsafe(_spawn)
        except RuntimeError:
            return 0
        return len(rows)

    def update_accounts_live(self, rows: list) -> int:
        """Push changed credentials into accounts of a running session."""
        by_uid = {str(r.get("uid") or ""): str(r.get("password") or "")
                  for r in rows or [] if isinstance(r, dict)}
        if not by_uid:
            return 0
        changed = 0
        with self._accounts_lock:
            for acc in self.accounts:
                pwd = by_uid.get(str(acc.get("uid") or ""))
                if pwd and acc.get("password") != pwd:
                    acc["password"] = pwd
                    changed += 1
        return changed

    # ── control ─────────────────────────────────────────────────
    def request_stop(self):
        self.thread_stop.set()

    def _count_join(self, uid: str):
        """One successful match join = one point for this run."""
        self.joined_uids.add(uid)
        self.total_joins += 1
        if (self.points_target and self.total_joins >= self.points_target
                and not self.completed_by_points):
            self.completed_by_points = True
            self.log("info", f"Task complete: {self.total_joins}/"
                             f"{self.points_target} points - stopping bots")
            self.request_stop()

    @property
    def stopped(self) -> bool:
        return self.thread_stop.is_set()

    async def _sleep(self, seconds: float):
        end = time.monotonic() + max(0.0, seconds)
        while time.monotonic() < end:
            if self.stopped:
                raise StopRequested()
            await asyncio.sleep(min(0.25, end - time.monotonic()))

    async def _login_gate(self):
        """Pace login starts and wait out the shared OAuth cooldown."""
        if self._login_lock is None:
            self._login_lock = asyncio.Lock()
        async with self._login_lock:
            while True:
                if self.stopped:
                    raise StopRequested()
                wait = self._rate_until - time.monotonic()
                if wait <= 0:
                    break
                await asyncio.sleep(min(wait, 1.0))
            # Shared login circuit breaker (managed by resilience.py): when the
            # upstream login is failing repeatedly, pause new attempts instead
            # of hammering it.  Half-open probes are allowed after cooldown.
            while True:
                if self.stopped:
                    raise StopRequested()
                retry = LOGIN_CIRCUIT.retry_after()
                if retry <= 0:
                    break
                await asyncio.sleep(min(retry, 0.5))
            gap = (self._last_login_start + self._login_interval
                   - time.monotonic())
            if gap > 0:
                await asyncio.sleep(gap)
            self._last_login_start = time.monotonic()

    def _note_rate_limit(self, uid: str):
        now = time.monotonic()
        if now - self._last_rate_note < 0.75:
            # Multiple concurrent requests can observe the same 429 burst;
            # debounce briefly so one burst raises one global pause.
            return
        self._last_rate_note = now
        old = self._rate_penalty
        self._rate_penalty = min(LOGIN_BACKOFF_MAX,
                                 max(LOGIN_BACKOFF_BASE, old * 1.8))
        pause = self._rate_penalty * random.uniform(0.9, 1.15)
        self._rate_until = max(self._rate_until, now + pause)
        # Slow the shared start rate until successes earn it back.
        self._login_interval = min(
            LOGIN_MAX_INTERVAL, max(LOGIN_MIN_INTERVAL, self._login_interval * 1.6))
        self.log("warn", f"OAuth rate limit (429) - pausing all logins "
                         f"for {pause:.1f}s · interval {self._login_interval:.2f}s",
                 uid)

    def _note_login_ok(self):
        self._login_ok += 1
        if self._login_ok % LOGIN_SPEEDUP_EVERY == 0:
            self._login_interval = max(
                LOGIN_MIN_INTERVAL, self._login_interval * 0.94)
        if self._rate_penalty:
            self._rate_penalty = (self._rate_penalty / 2
                                  if self._rate_penalty > 2 else 0.0)

    # ── DB helpers ──────────────────────────────────────────────
    # Writes are queued to a dedicated thread and committed in batches. Doing
    # them inline from the asyncio loop was the main reason big runs stalled:
    # 10k joins = 30k synchronous commits, so UDP replies arrived after the
    # join timeout. This writer keeps the event loop free.
    def _db(self):
        if self._conn is None:
            self._conn = _open_db()
        return self._conn

    def _writer_alive(self) -> bool:
        return (self._writer_thread is not None
                and self._writer_thread.is_alive())

    def _enqueue(self, item):
        try:
            self._write_queue.put_nowait(item)
        except queue.Full:
            pass

    def _set_account(self, account_id: int, **fields):
        if not fields or account_id is None:
            return
        fields["updated_at"] = _now()
        if self._writer_alive():
            self._enqueue(("account", account_id, fields))
            return
        cols = ", ".join(f"{key} = ?" for key in fields)
        with self._lock:
            try:
                self._db().execute(
                    f"UPDATE bot_accounts SET {cols} WHERE id = ? AND user_id = ?",
                    list(fields.values()) + [account_id, self.user_id])
                self._db().commit()
            except sqlite3.Error:
                pass

    def log(self, level: str, message: str, uid: str = ""):
        if uid:
            message = f"[{uid}] {message}"
        message = message[:900]
        try:
            px = sys.modules.get("eshu_proxy")
            if px is not None and hasattr(px, "log"):
                px.log(message)
        except Exception:
            pass
        if self._writer_alive():
            self._enqueue(("log", level, message, _now()))
            return
        with self._lock:
            try:
                conn = self._db()
                conn.execute(
                    "INSERT INTO bot_logs (user_id, job_id, level, message, created_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (self.user_id, self.job_id, level, message, _now()))
                conn.commit()
                self._log_count += 1
                if self._log_count % 200 == 0:
                    conn.execute(
                        "DELETE FROM bot_logs WHERE user_id = ? AND id <= ("
                        "SELECT id FROM bot_logs WHERE user_id = ? ORDER BY id"
                        " DESC LIMIT 1 OFFSET ?)",
                        (self.user_id, self.user_id, LOG_KEEP))
                    conn.commit()
            except sqlite3.Error:
                pass

    def _bump_matches(self, account_id: int):
        """matches_joined += 1 in the DB (atomic, never clobbered)."""
        if account_id is None:
            return
        if self._writer_alive():
            self._enqueue(("inc", account_id))
            return
        with self._lock:
            try:
                self._db().execute(
                    "UPDATE bot_accounts SET matches_joined = matches_joined + 1"
                    " WHERE id = ? AND user_id = ?", (account_id, self.user_id))
                self._db().commit()
            except sqlite3.Error:
                pass

    def _update_run(self, **fields):
        fields = {k: v for k, v in fields.items() if k != "id"}
        if not fields:
            return
        if self._writer_alive():
            self._enqueue(("run", fields))
            return
        cols = ", ".join(f"{key} = ?" for key in fields)
        with self._lock:
            try:
                self._db().execute(
                    f"UPDATE match_runs SET {cols} WHERE id = ? AND user_id = ?",
                    list(fields.values()) + [self.run_id, self.user_id])
                self._db().commit()
            except sqlite3.Error:
                pass

    def _start_writer(self):
        self._writer_stop.clear()
        self._writer_thread = threading.Thread(
            target=self._writer_loop, name=f"jnlnalso-db-{self.user_id}",
            daemon=True)
        self._writer_thread.start()

    def _stop_writer(self):
        self._writer_stop.set()
        thread = self._writer_thread
        if thread is not None:
            thread.join(timeout=8.0)
            self._writer_thread = None

    def _writer_loop(self):
        conn = _open_db()
        logs_written = 0
        try:
            while True:
                try:
                    item = self._write_queue.get(timeout=0.25)
                except queue.Empty:
                    if self._writer_stop.is_set():
                        break
                    continue
                batch = [item]
                while len(batch) < 1000:
                    try:
                        batch.append(self._write_queue.get_nowait())
                    except queue.Empty:
                        break
                try:
                    logs_written += self._flush_batch(conn, batch)
                except Exception:
                    # A writer bug must never silently kill the DB thread.
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                if logs_written >= 1000:
                    logs_written = 0
                    try:
                        conn.execute(
                            "DELETE FROM bot_logs WHERE user_id = ? AND id <= ("
                            "SELECT id FROM bot_logs WHERE user_id = ? ORDER BY"
                            " id DESC LIMIT 1 OFFSET ?)",
                            (self.user_id, self.user_id, LOG_KEEP))
                        conn.commit()
                    except sqlite3.Error:
                        pass
        finally:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def _flush_batch(self, conn, batch) -> int:
        logs = []
        accounts = {}
        matches_inc = {}
        run_fields = {}
        for item in batch:
            kind = item[0]
            if kind == "log":
                logs.append(item[1:])
            elif kind == "account":
                _, account_id, fields = item
                accounts.setdefault(account_id, {}).update(fields)
            elif kind == "inc":
                matches_inc[item[1]] = matches_inc.get(item[1], 0) + 1
            elif kind == "run":
                run_fields.update(item[1])
        for attempt in range(2):
            try:
                for account_id, fields in accounts.items():
                    cols = ", ".join(f"{key} = ?" for key in fields)
                    conn.execute(
                        f"UPDATE bot_accounts SET {cols} WHERE id = ? AND user_id = ?",
                        list(fields.values()) + [account_id, self.user_id])
                for account_id, inc in matches_inc.items():
                    conn.execute(
                        "UPDATE bot_accounts SET matches_joined = matches_joined + ?"
                        " WHERE id = ? AND user_id = ?",
                        (inc, account_id, self.user_id))
                if run_fields:
                    cols = ", ".join(f"{key} = ?" for key in run_fields)
                    conn.execute(
                        f"UPDATE match_runs SET {cols} WHERE id = ? AND user_id = ?",
                        list(run_fields.values()) + [self.run_id, self.user_id])
                if logs:
                    conn.executemany(
                        "INSERT INTO bot_logs (user_id, job_id, level, message, created_at)"
                        " VALUES (?, ?, ?, ?, ?)",
                        [(self.user_id, self.job_id, level, message, stamp)
                         for level, message, stamp in logs])
                conn.commit()
                return len(logs)
            except sqlite3.Error as exc:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
                low = str(exc).lower()
                if attempt == 0 and ("locked" in low or "busy" in low):
                    time.sleep(0.1)
                    continue
                return 0
        return 0

    # ── main entry ──────────────────────────────────────────────
    async def _watch_stop(self, monitor):
        """Cancel every in-flight bot as soon as stop is requested.

        Without this, bots blocked in login / TCP connect / UDP joins would
        finish their current step before noticing the stop flag, which made
        Stop feel unresponsive.
        """
        while not self.stopped:
            await asyncio.sleep(0.1)
        if not monitor.done():
            monitor.cancel()
        for task in list(self._tasks):
            if not task.done():
                task.cancel()

    async def run(self):
        try:
            self._start_writer()
            loop = asyncio.get_running_loop()
            self._loop = loop
            self._resolve_account_ids()
            self._executor = ThreadPoolExecutor(
                max_workers=max(1, min(self.concurrency, LOGIN_CONCURRENCY)),
                thread_name_prefix=f"jnlnalso-login-{self.user_id}")
            self._like_executor = ThreadPoolExecutor(
                max_workers=LIKE_CONCURRENCY,
                thread_name_prefix=f"jnlnalso-like-{self.user_id}")
            map_id, is_craftland = parse_map_code(self.map_code)
            self.raw_match_start = build_match_start(self.map_code)
            kind = "CRAFTLAND" if is_craftland else "BR"
            total = len(self.accounts)
            self._total_accounts = total
            self._all_accounts_mode = total > 0 and self.concurrency >= total
            limit = max(1, total if self._all_accounts_mode else self.concurrency)
            self.log("info", f"Runner started · map {map_id} ({kind}) · "
                             f"{total} accounts · parallel {limit}"
                             f"{' (all)' if self._all_accounts_mode else ''} · "
                             f"match {self.match_time:g}s · delay {self.delay:g}s"
                             f" · continuous until Stop")
            self._update_run(status="running", started_at=_now(), total_bots=total)

            sem = asyncio.Semaphore(limit)
            self._sem = sem
            tasks = []
            for acc in self.accounts:
                if not acc.get("id"):
                    self.log("warn", f"Account without DB row id skipped: "
                                     f"{acc.get('uid')!r}")
                    continue
                tasks.append(asyncio.create_task(self._bot_loop(acc, sem)))
            self._tasks = tasks
            monitor = asyncio.create_task(self._monitor())
            watcher = asyncio.create_task(self._watch_stop(monitor))
            results = None
            try:
                results = await asyncio.gather(*tasks, return_exceptions=True)
            finally:
                if not monitor.done():
                    monitor.cancel()
                if not watcher.done():
                    watcher.cancel()
                await asyncio.gather(monitor, watcher, return_exceptions=True)

            # Accounts added while running live in self._tasks; drain them too.
            extras = [t for t in self._tasks if not t.done()]
            for task in extras:
                task.cancel()
            if extras:
                await asyncio.gather(*extras, return_exceptions=True)

            for res in results or ():
                if isinstance(res, (asyncio.CancelledError, StopRequested)):
                    continue
                if isinstance(res, BaseException):
                    self.log("error", f"Bot task crashed: {res!r}")

            if self.stopped:
                done = self.completed_by_points
                if self.job_id is None:
                    self._update_run(status="completed" if done else "stopped",
                                     stopped_at=_now(),
                                     joined=len(self.joined_uids),
                                     total_bots=self._total_accounts,
                                     points=self.total_joins,
                                     likes_sent=self.likes_sent)
                self.log("warn", "Runner stopped: points target reached"
                         if done else "Runner stopped by user")
            else:
                if self.job_id is None:
                    self._update_run(status="completed", stopped_at=_now(),
                                     joined=len(self.joined_uids),
                                     total_bots=self._total_accounts,
                                     points=self.total_joins,
                                     likes_sent=self.likes_sent)
                self.log("info", f"Runner completed · "
                                 f"{len(self.joined_uids)} account(s) joined")
        except StopRequested:
            if self.job_id is None:
                self._update_run(status="completed" if self.completed_by_points
                                 else "stopped", stopped_at=_now(),
                                 joined=len(self.joined_uids),
                                 total_bots=self._total_accounts,
                                 points=self.total_joins,
                                 likes_sent=self.likes_sent)
            self.log("warn", "Runner stopped by user")
        except asyncio.CancelledError:
            if self.job_id is None:
                self._update_run(status="completed" if self.completed_by_points
                                 else "stopped", stopped_at=_now(),
                                 joined=len(self.joined_uids),
                                 total_bots=self._total_accounts,
                                 points=self.total_joins,
                                 likes_sent=self.likes_sent)
            self.log("warn", "Runner stopped by user")
        except Exception as exc:
            if self.job_id is not None:
                # Queue-owned jobs: the worker records the failure and decides
                # whether to retry with backoff (fenced by worker_id+attempt).
                self._run_error = exc
                self.log("error", f"Runner crashed: {exc}")
                raise
            self._update_run(status="failed", stopped_at=_now())
            self.log("error", f"Runner crashed: {exc}")
        finally:
            self._loop = None
            self._sem = None
            # Let the loop finish its cancellation bookkeeping BEFORE tearing
            # down the thread pools; otherwise a still-running coroutine can
            # call run_in_executor() on a shut-down pool ("cannot schedule new
            # futures after shutdown").
            try:
                current = asyncio.current_task()
                pending = [t for t in asyncio.all_tasks()
                           if t is not current and not t.done()]
                for t in pending:
                    t.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
            except Exception:
                pass
            if self._like_tasks:
                try:
                    await asyncio.wait(list(self._like_tasks), timeout=5.0)
                except Exception:
                    pass
                for task in list(self._like_tasks):
                    if not task.done():
                        task.cancel()
                if self._like_tasks:
                    await asyncio.gather(*list(self._like_tasks),
                                         return_exceptions=True)
            if self._like_executor is not None:
                try:
                    self._like_executor.shutdown(wait=True, cancel_futures=True)
                except Exception:
                    pass
                self._like_executor = None
            if self._executor is not None:
                try:
                    self._executor.shutdown(wait=True, cancel_futures=True)
                except Exception:
                    pass
                self._executor = None
            self._stop_writer()
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    async def _monitor(self):
        while True:
            await asyncio.sleep(2)
            try:
                self._update_run(joined=len(self.joined_uids),
                                 total_bots=self._total_accounts,
                                 points=self.total_joins,
                                 likes_sent=self.likes_sent)
            except Exception:
                pass

    # ── per-account loop ────────────────────────────────────────
    async def _bot_loop(self, acc: dict, sem: asyncio.Semaphore):
        # Continuous contract: an account never leaves the run until Stop.
        # Every failure backs off (capped) and retries; every match that ends
        # or gets cut short is followed by a fresh rejoin after `delay`.
        uid = str(acc.get("uid") or "")
        acc_id = acc.get("id")
        streak = int(acc.get("fail_streak") or 0)
        round_no = 1
        fail_count = 0
        completed = 0
        wave_rounds = int(self.rounds or 0) if int(self.rounds or 0) > 0 else 0
        max_failures = min(8, max(3, wave_rounds)) if wave_rounds else 0

        while not self.stopped and (not wave_rounds or completed < wave_rounds):
            wait = max(0.0, float(self.delay))
            async with sem:
                if self.stopped:
                    return
                try:
                    await self._play_round(acc, uid, round_no)
                except asyncio.CancelledError:
                    self._set_account(acc_id, status="idle")
                    raise
                except StopRequested:
                    self._set_account(acc_id, status="idle")
                    return
                except RateLimited as exc:
                    # A 429 is temporary IP throttling, not an account
                    # failure: never count it toward wave give-up.  The shared
                    # _login_gate already paused all starts; add a tiny jitter
                    # wait so retries do not stampede when the gate reopens.
                    self._set_account(acc_id, status="offline",
                                      fail_streak=streak, last_error=str(exc))
                    wait = max(wait, random.uniform(1.5, 4.0))
                    if fail_count % 10 == 0:
                        self.log("info", f"OAuth rate limit retry · waiting "
                                         f"for shared gate", uid)
                except LoginFailed as exc:
                    fail_count += 1
                    streak += 1
                    self._set_account(acc_id, status="offline",
                                      fail_streak=streak, last_error=str(exc))
                    if fail_count <= 2 or fail_count % 10 == 0:
                        self.log("warn", f"Login failed (retry {fail_count}): "
                                         f"{exc}", uid)
                    wait = min(120.0, max(wait, 3.0 * (2 ** min(fail_count - 1, 5))))
                    if max_failures and fail_count >= max_failures:
                        self.log("warn", f"Giving up after {fail_count} failed attempt(s) in this wave", uid)
                        self._set_account(acc_id, status="idle", fail_streak=streak, last_error=str(exc))
                        return
                except Exception as exc:
                    fail_count += 1
                    streak += 1
                    self._set_account(acc_id, status="offline",
                                      fail_streak=streak, last_error=str(exc))
                    if fail_count <= 2 or fail_count % 10 == 0:
                        self.log("warn", f"Round error (retry {fail_count}): "
                                         f"{exc}", uid)
                    wait = min(60.0, max(wait, 2.0 * (2 ** min(fail_count - 1, 4))))
                    if max_failures and fail_count >= max_failures:
                        self.log("warn", f"Giving up after {fail_count} failed attempt(s) in this wave", uid)
                        self._set_account(acc_id, status="idle", fail_streak=streak, last_error=str(exc))
                        return
                else:
                    streak = 0
                    fail_count = 0
                    # Match ended or was cut short: count it and loop back in
                    # after `delay`. Atomic DB-side increment keeps totals.
                    self._bump_matches(acc_id)
                    acc["matches_joined"] = int(acc.get("matches_joined") or 0) + 1
                    self._set_account(acc_id, status="idle",
                                      fail_streak=0, last_error=None)
                    self.finished += 1
                    completed += 1
                    round_no += 1
                    wait = max(0.0, float(self.delay))
            if self.stopped:
                return
            if wave_rounds and completed >= wave_rounds:
                return
            if wait > 0:
                end = time.monotonic() + wait
                while not self.stopped and time.monotonic() < end:
                    await asyncio.sleep(min(0.5, max(0.0, end - time.monotonic())))

    # ── one full match: TCP login chain + UDP join + keepalive ──
    async def _login_account(self, acc: dict, uid: str) -> dict:
        # Cap parallel logins (JNL_LOGIN_CONCURRENCY) independently of bots.
        async with self._login_sem:
            return await self._login_account_impl(acc, uid)

    async def _login_account_impl(self, acc: dict, uid: str) -> dict:
        await self._login_gate()
        if self.stopped:
            raise StopRequested()
        if self._executor is None:
            raise LoginFailed("login executor unavailable")
        try:
            loop = asyncio.get_running_loop()
            s = await loop.run_in_executor(
                self._executor, login, uid, acc["password"])
        except asyncio.CancelledError:
            raise
        except RuntimeError as exc:
            if "shutdown" in str(exc).lower():
                raise LoginFailed(str(exc)) from exc
            msg = str(exc)
            if _is_upstream_error(msg):
                LOGIN_CIRCUIT.record_failure(msg)
            raise LoginFailed(msg) from exc
        except Exception as exc:
            msg = str(exc)
            if _is_upstream_error(msg):
                # Only upstream outages open the shared circuit - one bad
                # account must never pause every other bot.
                LOGIN_CIRCUIT.record_failure(msg)
            if _is_rate_limit(msg):
                self._note_rate_limit(uid)
                raise RateLimited(msg) from exc
            raise LoginFailed(msg) from exc
        LOGIN_CIRCUIT.record_success()
        self._note_login_ok()
        s["_login_ts"] = time.time()
        self._sessions[uid] = s
        return s

    async def _tcp_with_retries(self, s: dict):
        last_exc = None
        for attempt in range(2):
            try:
                match = await self._tcp_phase(s)
            except StopRequested:
                raise
            except Exception as exc:
                last_exc = exc
                match = None
            if match is not None:
                return match, None
            if attempt == 0 and not self.stopped:
                await self._sleep(1.5)
        return None, last_exc

    async def _play_round(self, acc: dict, uid: str, round_no: int):
        s = self._sessions.get(uid)
        fresh = False
        if (s is None
                or time.time() - float(s.get("_login_ts") or 0) > SESSION_TTL):
            s = await self._login_account(acc, uid)
            fresh = True
            self.log("info", f"Round {round_no}: logged in · "
                             f"nick={s.get('nickname')!r}"
                             f" region={s.get('region')}", uid)

        match, last_tcp_exc = await self._tcp_with_retries(s)
        if match is None and not fresh and not self.stopped:
            # Cached MajorLogin session was rejected or expired. Get a fresh
            # one once, then retry the TCP phase.
            self._sessions.pop(uid, None)
            s = await self._login_account(acc, uid)
            fresh = True
            self.log("info", f"Round {round_no}: fresh login · "
                             f"nick={s.get('nickname')!r}", uid)
            match, last_tcp_exc = await self._tcp_with_retries(s)
        if match is None:
            self._sessions.pop(uid, None)
            if last_tcp_exc is not None:
                detail = (f" · {type(last_tcp_exc).__name__}: "
                          f"{last_tcp_exc}")
            else:
                detail = f" · no match response within {MATCH_WAIT:.0f}s"
            raise RuntimeError(f"no UDP server received{detail}")
        if self.stopped:
            raise StopRequested()

        join_sem = self._join_sem
        await join_sem.acquire()
        released = [False]

        def _release_join():
            # Release the handshake slot the moment cmd=176 confirms (or on
            # error) so 1000+ bots can be inside matches at the same time.
            if not released[0]:
                released[0] = True
                join_sem.release()

        try:
            joined = await self._udp_phase(match, uid, s, acc,
                                           on_joined=_release_join)
        except Exception:
            self._sessions.pop(uid, None)
            raise
        finally:
            _release_join()
        if not joined:
            self._sessions.pop(uid, None)
            raise RuntimeError("join timeout (no cmd=176)")
        self._count_join(uid)
        if self.like_api_url:
            task = asyncio.create_task(self._send_workshop_like(s, uid))
            self._like_tasks.add(task)
            task.add_done_callback(self._like_tasks.discard)

    def _bump_likes(self, n: int = 1):
        self.likes_sent += int(n or 0)

    async def _send_workshop_like(self, s: dict, uid: str):
        if not self.like_api_url:
            return
        loop = asyncio.get_running_loop()
        executor = self._like_executor or self._executor
        if executor is None:
            return
        try:
            await loop.run_in_executor(
                executor,
                partial(send_workshop_like, s["jwt"], self.map_code))
        except Exception as exc:
            now = time.monotonic()
            # Avoid flooding the log with one HTTP 500 line per account while
            # still surfacing the first failure and periodic summaries.
            if now - self._last_like_fail_log >= 15.0:
                self._last_like_fail_log = now
                self.log("warn", f"Workshop like failed: {str(exc)[:300]}", uid)
            return
        self._bump_likes(1)
        self.log("ok", "LIKE SENT", uid)

    async def _tcp_phase(self, s: dict):
        reader, writer, proxy = await open_tcp(
            s["host"], s["port"], timeout=CONNECT_TIMEOUT)
        fr = FrameReader(reader)
        hb_stop = asyncio.Event()
        hb_task = None
        try:
            enc = aes_enc(s["jwt"].encode(), s["key"], s["iv"])
            auth = (bytes([0x8d, region_byte(s["region"])])
                    + int(s["acc_id"]).to_bytes(8, "big")
                    + int(s["kts"]).to_bytes(4, "big")
                    + bytes(4)
                    + int(s["kts"]).to_bytes(4, "big")
                    + len(enc).to_bytes(4, "big") + enc)
            writer.write(auth)
            await writer.drain()

            # drain AUTH response window
            end = time.time() + 2.5
            while time.time() < end:
                if self.stopped:
                    raise StopRequested()
                frame = await fr.next_frame(timeout=0.4)
                if frame is None and reader.at_eof():
                    raise RuntimeError("server closed after AUTH")

            c = (_fv(1, 6) + _fb(2, _fv(1, 3) + _fs(2, "2019121269")
                                 + _fv(3, 2) + _fv(4, 1)))
            writer.write(tcp_frame("1d14", c, s["key"], s["iv"]))
            await writer.drain()
            await self._sleep(0.4)

            writer.write(tcp_frame(MATCH_OPCODE, bytes.fromhex(PRELOAD_HEX),
                                   s["key"], s["iv"]))
            await writer.drain()

            end = time.time() + PRELOAD_WAIT
            while time.time() < end:
                if self.stopped:
                    raise StopRequested()
                frame = await fr.next_frame(timeout=0.4)
                if frame is None:
                    if reader.at_eof():
                        raise RuntimeError("server closed during preload")
                    continue
                op, payload = frame
                if op.hex() != "0e00":
                    continue
                tree = parse_proto(payload)
                if to_int(_first(tree, 4)) == 32:
                    break

            writer.write(tcp_frame(MATCH_OPCODE, self.raw_match_start,
                                   s["key"], s["iv"]))
            await writer.drain()
            hb_task = asyncio.create_task(
                tcp_heartbeat(writer, hb_stop, s, TCP_HEARTBEAT))

            end = time.time() + MATCH_WAIT
            frames = 0
            ops = []
            while time.time() < end:
                if self.stopped:
                    raise StopRequested()
                frame = await fr.next_frame(timeout=0.5)
                if frame is None:
                    if reader.at_eof():
                        raise RuntimeError("server closed before match response")
                    continue
                frames += 1
                op, payload = frame
                if len(ops) < 8:
                    ops.append(op.hex())
                if op.hex() != "0e00":
                    continue
                tree = parse_proto(payload)
                if to_int(_first(tree, 4)) != 16:
                    continue
                inner = _first(tree, 5)
                if isinstance(inner, (bytes, bytearray)):
                    inner = parse_proto(bytes(inner))
                if not isinstance(inner, dict):
                    continue
                udp = to_str(_first(inner, 2))
                if not udp or ":" not in udp:
                    udp = find_udp_server(inner) or ""
                if not udp or ":" not in udp:
                    continue
                return {
                    "udp_server": udp,
                    "udp_key": to_str(_first(inner, 3)),
                    "match_id": to_int(_first(inner, 1)),
                    "room_code": to_str(_first(inner, 19)),
                    "room_name": to_str(_first(inner, 20)),
                    "mask": _resolve_mask(to_str(_first(inner, 42))),
                    "account_id": int(s["acc_id"]),
                    "proxy": proxy,
                }
            raise RuntimeError(
                f"match-start no answer in {MATCH_WAIT:.0f}s · {frames} "
                f"frame(s)" + (f" · ops: {','.join(ops)}" if ops else ""))
        finally:
            hb_stop.set()
            if hb_task is not None:
                try:
                    await asyncio.wait_for(hb_task, timeout=1.0)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    hb_task.cancel()
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:
                pass

    async def _udp_phase(self, match: dict, uid: str, s: dict, acc: dict,
                         on_joined=None) -> bool:
        try:
            key = bytes.fromhex(match["udp_key"])
        except Exception:
            raise RuntimeError("bad udp_key")
        if len(key) != 16:
            raise RuntimeError("udp_key not 16 bytes")
        mask = match["mask"] or DEFAULT_MASK
        if not (isinstance(mask, str) and len(mask) == 5
                and sorted(mask) == list("01234")):
            mask = DEFAULT_MASK
        try:
            host, port = match["udp_server"].rsplit(":", 1)
            port = int(port)
        except Exception:
            raise RuntimeError("invalid UDP server")

        # SOCKS5 UDP relay through the proxy that carried the TCP match
        # handshake (so the game sees one consistent IP), direct as fallback.
        try:
            udp = await open_udp(host, port, prefer=match.get("proxy"),
                                 timeout=CONNECT_TIMEOUT)
        except Exception as exc:
            raise RuntimeError(f"UDP connect: {exc}")

        recv_orders = set()
        ack_next = [0]
        ack_sent = [0]
        last_ack = [time.time()]
        last_force = [0.0]
        stop_udp = asyncio.Event()
        t_ping = [time.time()]
        cmd176 = [False]
        was_online = [False]
        ping_task = None
        idle_task = None

        async def tx(pkt):
            try:
                await udp.send(pkt)
            except OSError as exc:
                raise RuntimeError(f"UDP send: {exc}")

        async def rx(timeout=1.0):
            return await udp.recv(65536, timeout=timeout)

        async def send_ack(n, force=False):
            ack_sent[0] = n
            last_ack[0] = time.time()
            await tx(pkt_ack(n, key, mask, msg_key=0x68))

        def body_plain(h, pkt):
            off = h["header_len"] + h.get("extra", 0)
            b = pkt[off:off + h["length"]]
            pl = udp_dec(b, key) if h["flags"] & 1 else b
            if h["flags"] & 1:
                pl = strip_tea_pad(pl)
            return pl

        async def handle(data):
            h = decode_header(data, key, mask)
            if not h:
                return None
            if h["cmd"] == 176 and not cmd176[0]:
                # cmd=176 itself confirms the join; mark online before parsing
                # the body so a malformed layout cannot lose the join.
                cmd176[0] = True
                was_online[0] = True
                if on_joined is not None:
                    on_joined()
                self.joined_uids.add(uid)
                self._set_account(acc.get("id"), status="online", fail_streak=0,
                                  last_error=None)
                try:
                    eid, _aid, _pos = parse_player_sync(body_plain(h, data))
                except Exception:
                    eid = 0
                if uid not in self._joined_once:
                    self._joined_once.add(uid)
                    detail = f" · entity id {eid}" if eid else ""
                    self.log("ok", f"JOINED match{detail}", uid)
                    total = len(self.joined_uids)
                    if total % 100 == 0:
                        self.log("info", f"JOINED total: {total} accounts")
            oid = h.get("orderId")
            if oid is not None and h["cmd"] != 2:
                # Only reliable (ordered) packets are acknowledged.
                recv_orders.add(oid)
                while ack_next[0] in recv_orders:
                    ack_next[0] += 1
                if oid >= ack_next[0]:
                    ack_next[0] = oid + 1
                await send_ack(max(1, ack_next[0]))
            return h

        async def wait_for(pred, timeout):
            end = time.time() + timeout
            while time.time() < end:
                if self.stopped:
                    raise StopRequested()
                data = await rx(0.5)
                if data is None:
                    continue
                if data == b"":
                    return False
                h = await handle(data)
                if h and pred(h):
                    return True
            return False

        async def ping_loop():
            while not stop_udp.is_set():
                tick = (PING_TICK_BASE - 2 * int(
                    (time.time() - t_ping[0]) * 1000)) & 0xFFFFFFFF
                try:
                    await udp.send(pkt_ping(tick, key, mask))
                except OSError:
                    return
                try:
                    await asyncio.wait_for(stop_udp.wait(), timeout=PING_INTERVAL)
                    return
                except asyncio.TimeoutError:
                    pass

        async def idle_loop():
            while not stop_udp.is_set():
                try:
                    await udp.send(pkt_idle(key, mask))
                except OSError:
                    return
                try:
                    await asyncio.wait_for(stop_udp.wait(), timeout=IDLE_INTERVAL)
                    return
                except asyncio.TimeoutError:
                    pass

        async def force_ack():
            now = time.time()
            if (recv_orders and now - last_ack[0] > ACK_FORCE_AFTER
                    and now - last_force[0] > 0.2):
                last_force[0] = now
                highest = max(recv_orders) + 1
                if highest > ack_next[0]:
                    ack_next[0] = highest
                    await send_ack(highest, force=True)

        try:
            # pkt_hello with up to 3 tries before giving up on this server.
            hello_ok = False
            for _attempt in range(3):
                if self.stopped:
                    raise StopRequested()
                await tx(pkt_hello(str(match["account_id"]),
                                   str(1000 + int(time.time()) % 9000), key, mask))
                if await wait_for(lambda h: h["cmd"] == 1 and h["msg_key"] != 0x5E, 8.0):
                    hello_ok = True
                    break
            if not hello_ok:
                return False

            # Keepalive loops are created exactly once after pkt_hello.
            ping_task = asyncio.create_task(ping_loop())
            idle_task = asyncio.create_task(idle_loop())

            # pkt_auth3043 pair with up to 2 tries.
            auth_ok = False
            for _attempt in range(2):
                if self.stopped:
                    raise StopRequested()
                await tx(pkt_auth3043(1, match["account_id"], match["match_id"],
                                      key, mask, order_id=0, msg_key=0x60))
                await tx(pkt_auth3043(2, match["account_id"], match["match_id"],
                                      key, mask, order_id=1, msg_key=0x5E))
                if await wait_for(lambda h: h["cmd"] in (3044, 3045), 8.0):
                    auth_ok = True
                    break
            if not auth_ok:
                return False

            await self._sleep(1.0)
            join_packets = [
                pkt_prepare447(key, mask, order_id=2, msg_key=0x5E),
                pkt_join448(match["account_id"], match["match_id"],
                            s.get("nickname") or "",
                            self.map_code, match["room_name"],
                            match["udp_server"].rsplit(":", 1)[0],
                            key, mask, order_id=3, msg_key=0x60),
            ] + list(pkt_join_extra(key, mask, first_order_id=4))
            for pkt in join_packets[:2]:
                await tx(pkt)
            for extra in join_packets[2:]:
                await tx(extra)
                await asyncio.sleep(0.2)

            end = time.time() + ENTITY_WAIT
            seen_cmds = []
            burst_at = time.time() + 15.0
            resent = False
            while time.time() < end and not cmd176[0]:
                if self.stopped:
                    raise StopRequested()
                data = await rx(0.4)
                if data is None:
                    await force_ack()
                    if not resent and time.time() >= burst_at:
                        # One extra join burst if 176 has not arrived in 15s.
                        resent = True
                        for pkt in join_packets:
                            await tx(pkt)
                            await asyncio.sleep(0.1)
                    continue
                if data == b"":
                    break
                h = await handle(data)
                if h is not None and len(seen_cmds) < 30:
                    seen_cmds.append(h["cmd"])
            if not cmd176[0]:
                self.log("warn", f"cmd=176 nahi aaya · server cmds: {seen_cmds}", uid)
                return False

            end = time.time() + self.match_time
            while time.time() < end:
                if self.stopped:
                    raise StopRequested()
                data = await rx(0.5)
                if data is None:
                    await force_ack()
                    continue
                if data == b"":
                    break
                await handle(data)
            self._set_account(acc.get("id"), status="idle")
            return True
        finally:
            if was_online[0]:
                self._set_account(acc.get("id"), status="idle")
            stop_udp.set()
            tasks = [t for t in (ping_task, idle_task) if t is not None]
            for task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                try:
                    await asyncio.gather(*tasks, return_exceptions=True)
                except Exception:
                    pass
            try:
                udp.close()
            except Exception:
                pass


class RunnerHandle:
    def __init__(self, runner: Runner, on_finished=None):
        self.runner = runner
        # Optional bound callback supplied by the queue worker.  It runs after
        # the runner loop finished and BEFORE the handle is removed from
        # ``manager._runners`` so callers that observe is_running()==False also
        # observe the finalized DB state.
        self.on_finished = on_finished
        self.error = None
        self.thread = threading.Thread(
            target=self._main, name=f"jnlnalso-runner-{runner.user_id}", daemon=True)

    def start(self):
        self.thread.start()

    def is_alive(self) -> bool:
        return self.thread.is_alive()

    def join(self, timeout: float) -> bool:
        self.thread.join(timeout)
        return not self.thread.is_alive()

    def _main(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self.runner.run())
        except BaseException as exc:  # noqa: BLE001 - recorded for the worker
            self.error = exc
        finally:
            try:
                loop.close()
            except Exception:
                pass
            if self.on_finished is not None:
                try:
                    self.on_finished(self)
                except Exception:
                    pass
            try:
                manager._finished(self.runner.user_id, self)
            except Exception:
                pass


class RunnerManager:
    """Registry of live runners.

    Keyed by ``user:job`` so one admin can drive several map runs at once.
    The public helpers still work per user (is_running/stop/activity) and act
    on every live handle of that user.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._runners = {}

    @staticmethod
    def _key(user_id, tag) -> str:
        return f"{int(user_id)}:{tag}"

    def _handles(self, user_id: int) -> list:
        with self._lock:
            return [h for h in self._runners.values()
                    if int(h.runner.user_id) == int(user_id)]

    def handles_for(self, user_id: int) -> list:
        return self._handles(user_id)

    def is_running(self, user_id: int) -> bool:
        return any(h.thread.is_alive() for h in self._handles(user_id))

    def running_ids(self) -> set:
        with self._lock:
            return {int(h.runner.user_id) for h in self._runners.values()
                    if h.thread.is_alive()}

    def is_stopping(self, user_id: int) -> bool:
        return any(h.thread.is_alive() and h.runner.stopped
                   for h in self._handles(user_id))

    def activity_counts(self, user_id: int) -> dict:
        handles = [h for h in self._handles(user_id) if h.thread.is_alive()]
        return {"likes": sum(int(getattr(h.runner, "likes_sent", 0))
                             for h in handles),
                "like_status": ""}

    def start(self, *, run_id: int, user_id: int, accounts: list,
              map_code: str, match_time: float, delay: float,
              rounds: int, concurrency: int,
              like_api_url: str = "", job_id: str | None = None,
              points_target: int = 0, allow_multiple: bool = False) -> None:
        if not allow_multiple and self.is_running(user_id):
            raise RuntimeError("A session is already running for this user")
        runner = Runner(run_id, user_id, accounts, map_code, match_time,
                        delay, rounds, concurrency, like_api_url=like_api_url,
                        job_id=job_id, points_target=points_target)
        handle = RunnerHandle(runner)
        with self._lock:
            self._runners[self._key(user_id, job_id or run_id)] = handle
        handle.start()

    def attach(self, handle: RunnerHandle) -> None:
        """Adopt a handle created by a queue worker and start it.

        The worker builds the Runner/handle itself (it owns job fencing and the
        terminal DB transitions), but the handle must live in the same registry
        as UI-started sessions so Stop, status endpoints and tests see it.
        """
        user_id = handle.runner.user_id
        tag = getattr(handle.runner, "job_id", None) or id(handle)
        with self._lock:
            self._runners[self._key(user_id, tag)] = handle
        handle.start()

    def stop(self, user_id: int, wait: float = 2.5) -> bool:
        """Request stop on every live runner of the user and wait briefly."""
        handles = [h for h in self._handles(user_id) if h.thread.is_alive()]
        if not handles:
            return False
        for handle in handles:
            handle.runner.request_stop()
        deadline = time.monotonic() + max(0.0, wait)
        for handle in handles:
            handle.join(max(0.0, deadline - time.monotonic()))
        return True

    def _finished(self, user_id: int, handle: RunnerHandle):
        with self._lock:
            for key, current in list(self._runners.items()):
                if current is handle:
                    self._runners.pop(key, None)
                    break


manager = RunnerManager()

# ── ESHU VPS bridge: async one-shot entry used by eshu_proxy's web console ──
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_RUNNERS: set = set()


def _ensure_user(conn) -> int:
    row = conn.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
    if row is not None:
        return int(row[0])
    cur = conn.execute(
        "INSERT INTO users(username, password_hash, role, status, created_at)"
        " VALUES(?, ?, 'admin', 'approved', ?)",
        ("__eshu_vps__", "eshu-vps-local", _now()))
    conn.commit()
    return int(cur.lastrowid)


def _prepare_rows(accounts: list, map_code: str, rounds: int, match_time: float,
                  delay: float, concurrency: int):
    stamp = _now()
    epoch = time.time()
    conn = _open_db()
    try:
        user_id = _ensure_user(conn)
        rows = []
        for acc in accounts or []:
            if not isinstance(acc, dict):
                continue
            uid = str(acc.get("uid") or "").strip()
            pwd = str(acc.get("password") or "")
            if not uid or not pwd:
                continue
            ent = dict(acc)
            row = conn.execute(
                "SELECT id, password FROM bot_accounts WHERE user_id = ? AND uid = ?",
                (user_id, uid)).fetchone()
            if row is None:
                cur = conn.execute(
                    "INSERT INTO bot_accounts(user_id, uid, password, status,"
                    " fail_streak, matches_joined, created_at, updated_at)"
                    " VALUES(?, ?, ?, 'idle', 0, 0, ?, ?)",
                    (user_id, uid, pwd, stamp, stamp))
                acc_id = int(cur.lastrowid)
            else:
                acc_id = int(row["id"])
                if str(row["password"] or "") != pwd:
                    conn.execute(
                        "UPDATE bot_accounts SET password = ?, updated_at = ?"
                        " WHERE id = ? AND user_id = ?",
                        (pwd, stamp, acc_id, user_id))
            ent["id"] = acc_id
            ent["uid"] = uid
            ent["password"] = pwd
            ent.setdefault("matches_joined", 0)
            ent.setdefault("fail_streak", 0)
            rows.append(ent)
        conn.execute(
            "UPDATE bot_accounts SET status = 'idle', fail_streak = 0, last_error = NULL"
            " WHERE user_id = ?", (user_id,))
        code = str(map_code or "")
        code_type = "Craftland" if len(code) >= 30 else "BR"
        cur = conn.execute(
            "INSERT INTO match_runs(user_id, map_code, code_type, match_time,"
            " delay, rounds, concurrency, status, total_bots, started_at,"
            " started_epoch, enqueued_at, available_at, points, likes_sent)"
            " VALUES(?, ?, ?, ?, ?, ?, ?, 'starting', ?, ?, ?, ?, ?, 0, 0)",
            (user_id, code, code_type, float(match_time), float(delay),
             int(rounds), max(1, int(concurrency or 1)), len(rows), stamp,
             epoch, epoch, epoch))
        run_id = int(cur.lastrowid)
        conn.commit()
        return user_id, run_id, rows
    finally:
        try:
            conn.close()
        except Exception:
            pass


async def run_termux(*, accounts, map_code, rounds=1, match_time=150.0,
                     delay=2.0, region="IND", concurrency=0,
                     like_api_url="", **kwargs):
    """Run one wave of accounts for `rounds` matches and return when done."""
    try:
        rounds_i = max(1, int(rounds or 1))
    except (TypeError, ValueError):
        rounds_i = 1
    try:
        match_time_f = max(1.0, float(match_time or 150.0))
    except (TypeError, ValueError):
        match_time_f = 150.0
    try:
        delay_f = max(0.0, float(delay or 0.0))
    except (TypeError, ValueError):
        delay_f = 0.0
    rows = [dict(a) for a in (accounts or []) if isinstance(a, dict)]
    if not rows:
        return 0
    try:
        conc = int(concurrency or 0)
    except (TypeError, ValueError):
        conc = 0
    if conc <= 0:
        conc = len(rows)
    conc = max(1, min(conc, len(rows)))
    try:
        user_id, run_id, prepared = _prepare_rows(
            rows, map_code, rounds_i, match_time_f, delay_f, conc)
    except Exception as exc:
        print(f"[ESHU VPS] runner DB setup failed: {exc}", flush=True)
        return 0
    if not prepared:
        return 0
    runner = Runner(run_id, user_id, prepared, map_code, match_time_f,
                    delay_f, rounds_i, conc, like_api_url=like_api_url)
    with _ACTIVE_LOCK:
        _ACTIVE_RUNNERS.add(runner)
    try:
        await runner.run()
    finally:
        with _ACTIVE_LOCK:
            _ACTIVE_RUNNERS.discard(runner)
    return len(runner.joined_uids)


_orig_manager_running_ids = manager.running_ids
_orig_manager_stop = manager.stop


def _manager_running_ids():
    ids = set()
    try:
        ids = set(_orig_manager_running_ids())
    except Exception:
        ids = set()
    with _ACTIVE_LOCK:
        for r in _ACTIVE_RUNNERS:
            try:
                ids.add(int(r.user_id))
            except Exception:
                pass
    return ids


def _manager_stop(user_ids=None, wait: float = 2.5):
    targets = []
    if user_ids is None:
        targets = list(_manager_running_ids())
    elif isinstance(user_ids, (list, tuple, set)):
        targets = list(user_ids)
    else:
        targets = [user_ids]
    handles = []
    with manager._lock:
        for h in list(manager._runners.values()):
            try:
                uid = int(h.runner.user_id)
            except Exception:
                continue
            if not targets or uid in targets:
                handles.append(h)
    for h in handles:
        try:
            h.runner.request_stop()
        except Exception:
            pass
    with _ACTIVE_LOCK:
        for r in list(_ACTIVE_RUNNERS):
            try:
                uid = int(r.user_id)
            except Exception:
                uid = None
            if not targets or uid in targets:
                try:
                    r.request_stop()
                except Exception:
                    pass
    deadline = time.monotonic() + max(0.0, float(wait or 0.0))
    for h in handles:
        try:
            h.join(max(0.0, deadline - time.monotonic()))
        except Exception:
            pass
    return bool(handles or _ACTIVE_RUNNERS)


manager.running_ids = _manager_running_ids
manager.stop = _manager_stop
