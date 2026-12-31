"""ESHU CODEX proxy support — zero dependencies (asyncio + socket only).

Proxy line format:  ``host:port[:username[:password]]``

Sources (first non-empty wins):
  * ``JNL_PROXY_LIST`` environment variable (comma- or newline-separated)
  * ``proxies.txt`` (see :func:`proxies_file`)

Every outbound path of the bot uses the pool:

  * HTTP(S) login chain (OAuth / MajorLogin / GetLoginData / likes)
    -> ``requests`` proxies dict via :meth:`Proxy.requests_dict`
  * Match-server TCP (auth / preload / MATCH-START)
    -> :func:`open_tcp` (HTTP CONNECT tunnel, SOCKS5 fallback, direct last)
  * Match UDP join
    -> :func:`open_udp` (SOCKS5 UDP ASSOCIATE relay, direct last)

Set ``JNL_PROXY=0`` (or an empty list) to force direct connections.
"""

from __future__ import annotations

import asyncio
import base64
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path


# ═══════════════════════════════════════════════════════════════════════
#  Proxy spec + loading
# ═══════════════════════════════════════════════════════════════════════
@dataclass
class Proxy:
    host: str
    port: int
    username: str = ""
    password: str = ""

    @classmethod
    def parse(cls, line: str):
        """Parse 'host:port:user:pass' (also socks5://user:pass@host:port)."""
        line = (line or "").strip()
        if not line or line.startswith("#"):
            return None
        for prefix in ("socks5h://", "socks5://", "socks4://", "socks://",
                       "http://", "https://"):
            if line.lower().startswith(prefix):
                line = line[len(prefix):]
                break
        user = pw = ""
        if "@" in line:
            cred, _, line = line.partition("@")
            user, _, pw = cred.partition(":")
        parts = [p.strip() for p in line.split(":") if p.strip() != ""]
        if len(parts) < 2:
            return None
        try:
            port = int(parts[1])
        except ValueError:
            return None
        if not (0 < port < 65536):
            return None
        if len(parts) > 2 and not user:
            user = parts[2]
            pw = ":".join(parts[3:]) if len(parts) > 3 else ""
        return cls(host=parts[0], port=port, username=user, password=pw)

    def requests_dict(self) -> dict:
        """Proxy mapping for the ``requests`` library (HTTP proxy both ways)."""
        auth = f"{self.username}:{self.password}@" if self.username else ""
        url = f"http://{auth}{self.host}:{self.port}"
        return {"http": url, "https": url}

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"


def proxies_file() -> Path:
    """Path of the persisted proxy list (``JNL_PROXIES_FILE`` or local file)."""
    raw = (os.environ.get("JNL_PROXIES_FILE") or "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path(__file__).resolve().parent / "proxies.txt"


def load_proxies() -> list:
    """Load the proxy pool.

    Order: ``JNL_PROXY_LIST`` env → ``proxies.txt`` (see :func:`proxies_file`) →
    standard ``HTTP_PROXY`` / ``HTTPS_PROXY`` / ``ALL_PROXY`` env vars
    (e.g. the ``http://user:pass@host:port`` style used in ``.env``).
    Duplicates are merged, so any combination works.
    """
    if (os.environ.get("JNL_PROXY", "1").strip().lower()
            in ("0", "false", "no", "off")):
        return []
    raw = (os.environ.get("JNL_PROXY_LIST") or "").strip()
    lines = ([x for x in raw.replace(",", "\n").splitlines() if x.strip()]
             if raw else [])
    if not lines:
        path = proxies_file()
        try:
            lines = path.read_text(encoding="utf-8-sig").splitlines()
        except OSError:
            lines = []
    out, seen = [], set()

    def add(px):
        # Dedupe on host:port:username so the same exit with two different
        # credential sets (two pools) is kept as two pool entries.
        if px and f"{px.host}:{px.port}:{px.username}" not in seen:
            seen.add(f"{px.host}:{px.port}:{px.username}")
            out.append(px)

    for line in lines:
        add(Proxy.parse(line))
    for var in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
                "https_proxy", "http_proxy", "all_proxy"):
        val = (os.environ.get(var) or "").strip()
        if val:
            add(Proxy.parse(val))
    return out


def format_line(px: Proxy) -> str:
    """Serialize a Proxy back to ``host:port[:username[:password]]``."""
    parts = [px.host, str(px.port)]
    if px.username or px.password:
        parts.append(px.username)
        parts.append(px.password)
    return ":".join(parts)


def normalize_line(raw: str) -> str | None:
    """Normalize one proxy line (URL or colon form) for storage/display."""
    px = Proxy.parse(raw)
    return format_line(px) if px is not None else None


def proxy_key(px_or_line) -> str | None:
    """Stable identity for dedupe/removal: ``host:port:username``."""
    px = px_or_line if isinstance(px_or_line, Proxy) else Proxy.parse(str(px_or_line))
    if px is None:
        return None
    return f"{px.host}:{px.port}:{px.username}"


class ProxyPool:
    """Thread-safe round-robin pool with per-proxy failure cooldowns.

    The pool can be mutated live (add/remove/replace) while bots are running:
    every HTTP request, TCP handshake and UDP association picks from the same
    shared instance returned by :func:`get_pool`.
    """

    def __init__(self, proxies: list | None = None):
        self._lock = threading.RLock()
        self.proxies = list(proxies) if proxies is not None else load_proxies()
        self._idx = 0
        self._fail: dict = {}   # str(proxy) -> (consecutive_fails, cooldown_until)
        self._failure_hook = None

    def __bool__(self) -> bool:
        with self._lock:
            return bool(self.proxies)

    def __len__(self) -> int:
        with self._lock:
            return len(self.proxies)

    def snapshot(self) -> list:
        with self._lock:
            return list(self.proxies)

    def pick(self):
        """Next proxy, skipping ones inside a failure cooldown when possible."""
        with self._lock:
            if not self.proxies:
                return None
            n = len(self.proxies)
            now = time.time()
            for _ in range(n):
                px = self.proxies[self._idx % n]
                self._idx += 1
                _, until = self._fail.get(str(px), (0, 0.0))
                if until <= now:
                    return px
            return self.proxies[self._idx % n]   # all cooling down: use any

    def set_failure_hook(self, hook) -> None:
        """Register a callback invoked after any proxy failure (e.g. auto-refill)."""
        with self._lock:
            self._failure_hook = hook

    def report(self, proxy, ok: bool):
        if proxy is None:
            return
        key = str(proxy)
        hook = None
        with self._lock:
            fails, _ = self._fail.get(key, (0, 0.0))
            if ok:
                self._fail[key] = (0, 0.0)
            else:
                fails += 1
                cooldown = min(300.0, 10.0 * (2 ** min(fails - 1, 5)))
                self._fail[key] = (fails, time.time() + cooldown)
                hook = self._failure_hook
        if hook is not None and not ok:
            try:
                hook()
            except Exception:
                pass

    def add_lines(self, lines) -> tuple[int, int]:
        """Parse and append proxies live. Returns ``(added, skipped)``."""
        if isinstance(lines, str):
            lines = lines.replace(",", "\n").splitlines()
        added = skipped = 0
        with self._lock:
            existing = {proxy_key(px) for px in self.proxies}
            for raw in lines or ():
                px = Proxy.parse(str(raw))
                if px is None:
                    skipped += 1
                    continue
                key = proxy_key(px)
                if key in existing:
                    skipped += 1
                    continue
                existing.add(key)
                self.proxies.append(px)
                self._fail.pop(str(px), None)
                added += 1
        return added, skipped

    def remove(self, spec) -> int:
        """Remove proxies matching a key (``host:port:user``) or full line."""
        if isinstance(spec, (list, tuple, set)):
            return sum(self.remove(x) for x in spec)
        key = proxy_key(str(spec).strip())
        if not key:
            return 0
        removed = 0
        with self._lock:
            keep = []
            for px in self.proxies:
                if proxy_key(px) == key:
                    self._fail.pop(str(px), None)
                    removed += 1
                else:
                    keep.append(px)
            if removed:
                self.proxies = keep
                if self.proxies:
                    self._idx %= len(self.proxies)
                else:
                    self._idx = 0
        return removed

    def replace(self, proxies) -> None:
        """Swap the whole pool in place (live callers keep the same object)."""
        with self._lock:
            self.proxies = list(proxies or [])
            self._idx = 0
            valid = {str(px) for px in self.proxies}
            self._fail = {k: v for k, v in self._fail.items() if k in valid}

    def add(self, px: Proxy) -> bool:
        with self._lock:
            key = proxy_key(px)
            if key is None or any(proxy_key(x) == key for x in self.proxies):
                return False
            self.proxies.append(px)
            self._fail.pop(str(px), None)
            return True

    def status(self) -> list[dict]:
        """Snapshot for the control panel (never exposes full passwords)."""
        now = time.time()
        with self._lock:
            rows = []
            for px in self.proxies:
                fails, until = self._fail.get(str(px), (0, 0.0))
                rows.append({
                    "key": proxy_key(px),
                    "display": f"{px.host}:{px.port}" + (f" · {px.username}" if px.username else ""),
                    "host": px.host,
                    "port": px.port,
                    "username": px.username,
                    "cooling_s": max(0, int(round(until - now))) if until > now else 0,
                    "fails": int(fails),
                })
            return rows


_pool = None
_pool_lock = threading.Lock()


def get_pool() -> ProxyPool:
    """Process-wide singleton pool (loaded once from env/proxies.txt).

    Mutations via add_lines()/remove()/replace() take effect immediately for
    every running bot because all paths share this instance.
    """
    global _pool
    if _pool is None:
        with _pool_lock:
            if _pool is None:
                _pool = ProxyPool()
    return _pool


# ═══════════════════════════════════════════════════════════════════════
#  TCP tunnels
# ═══════════════════════════════════════════════════════════════════════
async def _open_raw(proxy: Proxy, timeout: float):
    return await asyncio.wait_for(
        asyncio.open_connection(proxy.host, proxy.port), timeout=timeout)


async def _http_connect(proxy: Proxy, host: str, port: int, timeout: float):
    """Tunnel host:port through an HTTP proxy via CONNECT."""
    reader, writer = await _open_raw(proxy, timeout)
    try:
        auth = ""
        if proxy.username:
            token = base64.b64encode(
                f"{proxy.username}:{proxy.password}".encode()).decode()
            auth = f"Proxy-Authorization: Basic {token}\r\n"
        writer.write(
            f"CONNECT {host}:{port} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"{auth}"
            f"Proxy-Connection: keep-alive\r\n\r\n".encode())
        await writer.drain()
        head = await asyncio.wait_for(
            reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        status = head.split(b"\r\n", 1)[0].decode(errors="replace")
        code = 0
        try:
            code = int(status.split()[1])
        except Exception:
            pass
        if code != 200:
            raise RuntimeError(f"HTTP CONNECT refused: {status!r}")
        return reader, writer
    except Exception:
        try:
            writer.close()
        except Exception:
            pass
        raise


async def _socks5_connect(proxy: Proxy, host: str, port: int, timeout: float):
    """Tunnel host:port through a SOCKS5 proxy (TCP CONNECT)."""
    reader, writer = await _open_raw(proxy, timeout)
    try:
        if proxy.username:
            await writer.write(bytes([0x05, 0x02, 0x00, 0x02]))  # no-auth + u/p
        else:
            await writer.write(bytes([0x05, 0x01, 0x00]))        # no-auth
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if resp[0] != 5:
            raise RuntimeError(f"SOCKS5 bad greeting {resp!r}")
        if proxy.username and resp[1] == 0x02:
            u, p = proxy.username.encode(), proxy.password.encode()
            await writer.write(bytes([0x01, len(u)]) + u
                               + bytes([len(p)]) + p)
            await writer.drain()
            ar = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            if ar[1] != 0:
                raise RuntimeError("SOCKS5 auth failed")
        try:
            addr = socket.inet_aton(host)
            req = (bytes([0x05, 0x01, 0x00, 0x01]) + addr
                   + struct.pack(">H", port))
        except OSError:
            hb = host.encode("idna")
            req = (bytes([0x05, 0x01, 0x00, 0x03, len(hb)]) + hb
                   + struct.pack(">H", port))
        await writer.write(req)
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        if resp[1] != 0x00:
            raise RuntimeError(f"SOCKS5 CONNECT rejected (RSV={resp[1]})")
        atyp = resp[3]
        if atyp == 0x01:
            await reader.readexactly(4)
        elif atyp == 0x03:
            ln = (await reader.readexactly(1))[0]
            await reader.readexactly(ln)
        elif atyp == 0x04:
            await reader.readexactly(16)
        await reader.readexactly(2)
        return reader, writer
    except Exception:
        try:
            writer.close()
        except Exception:
            pass
        raise


async def open_tcp(host: str, port: int, timeout: float = 15.0,
                   pool: ProxyPool | None = None):
    """Connect to host:port through the pool, direct as last resort.

    Returns ``(reader, writer, proxy_or_None)``.
    """
    pool = pool if pool is not None else get_pool()
    last_err = ""
    if pool:
        for _ in range(min(len(pool), 3)):
            px = pool.pick()
            if px is None:
                break
            ok = False
            for fn in (_http_connect, _socks5_connect):
                try:
                    reader, writer = await fn(px, host, port, timeout=timeout)
                    ok = True
                    break
                except Exception as exc:
                    last_err = (f"{fn.__name__} via {px}: "
                                f"{type(exc).__name__}: {exc}")
            if ok:
                pool.report(px, True)
                return reader, writer, px
            pool.report(px, False)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout)
        return reader, writer, None
    except Exception as exc:
        raise RuntimeError(
            f"TCP connect {host}:{port} failed"
            + (f" (proxies: {last_err})" if last_err else "")
            + f" (direct: {type(exc).__name__}: {exc})") from exc


# ═══════════════════════════════════════════════════════════════════════
#  UDP tunnels
# ═══════════════════════════════════════════════════════════════════════
class DirectUdp:
    """Plain UDP socket with the runner-facing send/recv/close API."""

    def __init__(self, sock):
        self.sock = sock

    async def send(self, pkt: bytes):
        loop = asyncio.get_running_loop()
        await loop.sock_sendall(self.sock, pkt)

    async def recv(self, size: int = 65536, timeout: float | None = None):
        loop = asyncio.get_running_loop()
        try:
            if timeout:
                return await asyncio.wait_for(
                    loop.sock_recv(self.sock, size), timeout=timeout)
            return await loop.sock_recv(self.sock, size)
        except asyncio.TimeoutError:
            return None
        except OSError:
            return b""

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


class Socks5Udp(DirectUdp):
    """Datagrams wrapped in SOCKS5 UDP-ASSOCIATE headers.

    ``keepalive`` holds the (reader, writer) of the TCP association; it must
    stay open for the relay to keep forwarding.
    """

    def __init__(self, sock, target_host: str, target_port: int, keepalive):
        super().__init__(sock)
        self.target = (target_host, target_port)
        self.keepalive = keepalive

    def _header(self) -> bytes:
        host, port = self.target
        try:
            addr = socket.inet_aton(host)
            return (struct.pack("!HBB", 0, 0, 0x01) + addr
                    + struct.pack("!H", port))
        except OSError:
            addr = host.encode("idna")
            return (struct.pack("!HBB", 0, 0, 0x03) + bytes([len(addr)])
                    + addr + struct.pack("!H", port))

    async def recv(self, size: int = 65536, timeout: float | None = None):
        data = await super().recv(size, timeout=timeout)
        if not data or len(data) < 4:
            return data if data else b""
        atyp = data[3]
        if atyp == 0x01:
            off = 4 + 4 + 2
        elif atyp == 0x03:
            off = 4 + 1 + data[4] + 2
        elif atyp == 0x04:
            off = 4 + 16 + 2
        else:
            off = 4
        return data[off:] if len(data) > off else b""

    def close(self):
        super().close()
        if self.keepalive:
            try:
                self.keepalive[1].close()
            except Exception:
                pass


async def udp_associate(proxy: Proxy, timeout: float = 15.0):
    """SOCKS5 UDP ASSOCIATE handshake.

    Returns ``(reader, writer, relay_host, relay_port)``. Keep the TCP
    connection (reader, writer) open for the lifetime of the association.
    """
    reader, writer = await _open_raw(proxy, timeout)
    try:
        if proxy.username:
            await writer.write(bytes([0x05, 0x02, 0x00, 0x02]))
        else:
            await writer.write(bytes([0x05, 0x01, 0x00]))
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if resp[0] != 5:
            raise RuntimeError(f"SOCKS5 UDP bad greeting {resp!r}")
        if proxy.username and resp[1] == 0x02:
            u, p = proxy.username.encode(), proxy.password.encode()
            await writer.write(bytes([0x01, len(u)]) + u
                               + bytes([len(p)]) + p)
            await writer.drain()
            ar = await asyncio.wait_for(reader.readexactly(2),
                                        timeout=timeout)
            if ar[1] != 0:
                raise RuntimeError("SOCKS5 UDP auth failed")
        # UDP ASSOCIATE: BND.ADDR/BND.PORT left to the server (0.0.0.0:0)
        await writer.write(bytes([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0])
                          + struct.pack(">H", 0))
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        if len(resp) < 4 or resp[1] != 0x00:
            rsv = resp[1] if len(resp) > 1 else b"?"
            raise RuntimeError(f"SOCKS5 UDP ASSOCIATE rejected (RSV={rsv})")
        atyp = resp[3]
        if atyp == 0x01:
            addr = socket.inet_ntoa(await reader.readexactly(4))
        elif atyp == 0x03:
            ln = (await reader.readexactly(1))[0]
            addr = (await reader.readexactly(ln)).decode(errors="replace")
        elif atyp == 0x04:
            addr = socket.inet_ntop(
                socket.AF_INET6, await reader.readexactly(16))
        else:
            addr = "0.0.0.0"
        port = struct.unpack(">H", await reader.readexactly(2))[0]
        if addr in ("0.0.0.0", "", "*") or port == 0:
            # Unspecified relay address -> send to the proxy itself.
            addr = proxy.host
            if port == 0:
                port = proxy.port
        return reader, writer, addr, port
    except Exception:
        try:
            writer.close()
        except Exception:
            pass
        raise


async def open_udp(host: str, port: int, prefer=None, timeout: float = 15.0,
                   pool: ProxyPool | None = None):
    """UDP endpoint for host:port.

    Prefers ``prefer`` (the proxy that carried the TCP match handshake so the
    game sees one consistent IP), then other pool proxies via SOCKS5 UDP
    ASSOCIATE, then a direct socket when no proxies are configured.
    """
    pool = pool if pool is not None else get_pool()
    loop = asyncio.get_running_loop()
    candidates = []
    if prefer is not None:
        candidates.append(prefer)
    if pool:
        for _ in range(min(len(pool), 3)):
            px = pool.pick()
            if px is not None and px not in candidates:
                candidates.append(px)
    for px in candidates:
        sock = None
        try:
            r, w, rh, rp = await udp_associate(px, timeout=timeout)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            await loop.sock_connect(sock, (rh, rp))
            pool.report(px, True)
            return Socks5Udp(sock, host, port, (r, w))
        except Exception:
            if pool:
                pool.report(px, False)
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        await loop.sock_connect(sock, (host, port))
    except OSError as exc:
        sock.close()
        raise RuntimeError(f"UDP connect {host}:{port}: {exc}") from exc
    return DirectUdp(sock)
