"""Pure-Python compatibility layer for running ESHU CODEX on a VPS / Railway.

The Termux build ships Cython modules compiled for Android aarch64.  On a
Linux VPS or Railway container those modules cannot be imported, so this layer
wires the pure-Python ``runner.py`` / ``schema.py`` / ``protocol.py`` /
``proxy.py`` modules into the same ``xnf_*`` module names that the sealed
``eshu_proxy.py`` console expects.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import types
from pathlib import Path


class _PoolAdapter:
    """Expose the eshu_proxy live pool to the pure-python TCP/UDP proxy code."""

    def __init__(self, proxy_mod):
        self.proxy_mod = proxy_mod
        self._lock = threading.Lock()
        self._idx = 0
        self._picked: dict[str, str] = {}

    def _entries(self):
        px = sys.modules.get("eshu_proxy")
        pool = getattr(px, "_POOL", None) if px is not None else None
        if pool is None:
            return [], None
        try:
            return pool.list_entries(), pool
        except Exception:
            return [], None

    def __bool__(self):
        entries, _ = self._entries()
        return bool(entries)

    def __len__(self):
        entries, _ = self._entries()
        return len(entries)

    def pick(self):
        entries, _pool = self._entries()
        if not entries:
            return None
        now_entries = [e for e in entries if int(e.get("cooling_s") or 0) <= 0]
        if not now_entries:
            now_entries = entries
        with self._lock:
            ent = now_entries[self._idx % len(now_entries)]
            self._idx += 1
        px = self.proxy_mod.Proxy.parse(str(ent.get("key") or ent.get("display") or ""))
        if px is None:
            return None
        with self._lock:
            self._picked[str(px)] = str(ent.get("key") or "http://" + str(px))
        return px

    def report(self, px, ok: bool):
        if px is None:
            return
        entries, pool = self._entries()
        key = None
        with self._lock:
            key = self._picked.get(str(px))
        if key is None:
            for ent in entries:
                try:
                    cand = self.proxy_mod.Proxy.parse(str(ent.get("key") or ent.get("display") or ""))
                except Exception:
                    cand = None
                if cand is not None and str(cand) == str(px):
                    key = str(ent.get("key"))
                    break
        if key is None or pool is None:
            return
        try:
            if ok:
                pool.mark_success(key)
            else:
                pool.mark_failure(key)
        except Exception:
            pass


def _read_accounts(base: Path):
    path = base / "accounts.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        data = None
    if isinstance(data, dict):
        for key in ("accounts", "data"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = []
    accs = [a for a in (data or []) if isinstance(a, dict) and a.get("uid")]
    if accs:
        return accs
    txt = base / "accounts.txt"
    try:
        lines = txt.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        lines = []
    out = []
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.replace("|", ":").replace(",", ":").split(":", 1)
        if len(parts) == 2 and parts[0].strip():
            out.append({"uid": parts[0].strip(), "password": parts[1].strip()})
    return out


def _load_dotenv(base: Path) -> None:
    """Load KEY=VALUE pairs from <base>/.env without overriding the process env."""
    path = base / ".env"
    try:
        if not path.is_file():
            return
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.lower().startswith("export "):
                line = line[7:].strip()
            key, _, val = line.partition("=")
            key = key.strip()
            if not key or not key.replace("_", "").isalnum():
                continue
            val = val.strip()
            if len(val) >= 2 and val[0] in ("'", '"') and val[-1] == val[0]:
                val = val[1:-1]
            if key not in os.environ:
                os.environ[key] = val
    except Exception:
        pass


def install(base_dir=None):
    """Register pure-python modules under the names eshu_proxy imports."""
    base = Path(base_dir or Path(__file__).resolve().parent).resolve()
    if str(base) not in sys.path:
        sys.path.insert(0, str(base))

    # .env is loaded before importing runner/proxy because they read tuning
    # env vars at import time.  Existing process env always wins.
    _load_dotenv(base)

    # Configure data paths BEFORE importing runner/proxy (they read env at
    # import time). Guest auto-generation needs the compiled xnf_gen/xnf_faah
    # modules which are not available in pure-Python VPS mode.
    os.environ.setdefault("JNL_DATA_DIR", str(base / "instance"))
    os.environ.setdefault("ESHU_NO_AUTO_GUEST", "1")
    os.environ.setdefault("ESHU_NO_TUNNEL", "0")

    import constants  # noqa: F401
    import protocol
    import proxy
    import runner
    import schema  # noqa: F401

    # Login + workshop metadata HTTP is direct; eshu_proxy's requests hook
    # only intercepts the workshop LIKE call for optional like-proxy routing.
    # TCP match handshakes and UDP game sockets go DIRECT too: routing them
    # through a dead public proxy pool just stalls joins and leaks sockets.
    protocol.get_pool = lambda: None
    proxy.get_pool = lambda: None
    adapter = _PoolAdapter(proxy)

    sys.modules["xnf_protocol"] = protocol
    sys.modules["xnf_runner"] = runner

    app = types.ModuleType("xnf_app")
    app.BASE_DIR = base
    app.ACCOUNTS_FILE = base / "accounts.json"
    app.ACCOUNTS_TXT = base / "accounts.txt"
    app.DEFAULT_REGION = str(getattr(protocol, "REGION", "IND") or "IND")
    app.DEFAULT_MAP_CODE = "#FREEFIRE58AE288D9791AED7096EEF7F8F714C8FQ905"
    app.DEFAULT_ROUNDS = 1
    app.DEFAULT_MAP_TIME = 150.0
    app.DEFAULT_DELAY = 2.0
    app.LOGO_LINES = ["ESHU CODEX"]
    app._load_accounts = lambda: _read_accounts(base)
    app._save_accounts = lambda accs: None
    app.gen_accounts = None
    app._ask = lambda *a, **k: ""
    app._ask_int = lambda *a, **k: 0
    app._clear = lambda *a, **k: None
    app.launch_animation = lambda *a, **k: None
    app.render_header = lambda *a, **k: None
    app.render_console_box = lambda *a, **k: None
    app._delete_accounts = lambda *a, **k: None
    app._split_accounts = lambda accs, map_code=None, *a, **k: [(list(accs or []), map_code)]
    app.main = lambda: 0
    sys.modules["xnf_app"] = app

    return {
        "protocol": protocol,
        "proxy": proxy,
        "runner": runner,
        "schema": schema,
        "app": app,
        "adapter": adapter,
    }
