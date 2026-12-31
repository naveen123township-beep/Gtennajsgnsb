#!/usr/bin/env python3
import atexit, email.utils, hashlib, hmac, json, os, shutil, struct, sys, tempfile, urllib.request
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python")
_BASE = Path(__file__).resolve().parent
_VAULT = _BASE / "vault"
_S = [bytes.fromhex(h) for h in ("04adb8e70014c72bb31c9b39ae8fc81641fc169d12116f9562cdb4a58aa2c9c8","f186dc3f90f1a33eab1a329fd74d83357a218f541778130fd19f14ab8374f49c","68dd1e8fd737b317e0cd4f5026c2752121a3491d5e86c87fb39dc1a1c6c7e5b6","7e3a4599f8bc8beebe590c12f57a6c3e52c6e8a916c35d69dcaabfaec950ada7")]
_K = bytes(_S[0][i]^_S[1][i]^_S[2][i]^_S[3][i] for i in range(32))
_TIME_URLS = ("https://www.google.com/generate_204", "https://www.cloudflare.com/cdn-cgi/trace", "https://1.1.1.1")
_MUTABLE = frozenset((
    "accounts.json", "accounts.txt", "access.json", "devices.json",
    "proxies.txt", "proxy.txt", "eshu_state.json", "index.html", ".env",
    "__pycache__",
    # Pure-Python VPS / Railway stack (not loaded on Android/Termux)
    "constants.py", "protocol.py", "proxy.py", "resilience.py", "runner.py",
    "schema.py", "vps_compat.py",
    # Deployment / documentation helpers
    "Dockerfile", "railway.json", "Procfile", "nixpacks.toml", "start.sh",
    "README.md", "vps_requirements.txt", "requirements.txt", ".gitignore",
    "instance", "bin", "cloudflared",
))

def _ad():
    p = Path("/proc/self/status")
    if p.is_file():
        for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            if ln.startswith("TracerPid:"):
                if int(ln.split(":",1)[1].strip()) != 0:
                    raise RuntimeError("Debugger detected.")
                break

def _online_utc_ts() -> int:
    last_err = None
    for url in _TIME_URLS:
        try:
            req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                hdr = resp.headers.get("Date")
                if hdr:
                    dt = email.utils.parsedate_to_datetime(hdr)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    return int(dt.astimezone(timezone.utc).timestamp())
        except Exception as e:
            last_err = e
    raise RuntimeError("Internet connection required to verify expiry (" + str(last_err) + ").")

def _check_expiry(exp_ts: int):
    if _online_utc_ts() > int(exp_ts):
        exp_str = datetime.fromtimestamp(int(exp_ts), tz=timezone.utc).strftime("%d %b %Y")
        raise RuntimeError(f"This build expired on {exp_str}.")

def _safe_msg(exc) -> str:
    s = str(exc)
    s = s.replace(bytes.fromhex("584e46").decode(), "ESHU")
    s = s.replace(bytes.fromhex("786e66").decode(), "eshu")
    return s


def _unseal(blob: bytes, name: str) -> bytes:
    if len(blob) < 77 or blob[:5] != bytes.fromhex("4553485531"):
        raise RuntimeError("Corrupt vault container.")
    salt, nonce = blob[5:21], blob[21:37]
    (clen,) = struct.unpack(">Q", blob[37:45])
    ct, tag = blob[45:45+clen], blob[45+clen:]
    if len(tag) != 32:
        raise RuntimeError("Invalid integrity tag.")
    dk = hashlib.pbkdf2_hmac("sha256", _K, salt + name.encode("utf-8"), 20000, dklen=64)
    ek, mk = dk[:32], dk[32:]
    if not hmac.compare_digest(tag, hmac.new(mk, blob[:45+clen], hashlib.sha256).digest()):
        raise RuntimeError("Vault tampering detected.")
    out = bytearray()
    ctr = 0
    while len(out) < clen:
        out.extend(hashlib.sha256(ek + nonce + struct.pack(">Q", ctr)).digest())
        ctr += 1
    return bytes(a ^ b for a, b in zip(ct, out[:clen]))

def _verify_tree(idx: dict):
    static = idx["s"]
    expected_root = set(static.keys()) | _MUTABLE | {"vault"}
    for entry in _BASE.iterdir():
        if entry.name not in expected_root:
            raise RuntimeError("Unauthorized file detected: " + entry.name)
    for rel, exp_hash in static.items():
        fp = _BASE / rel
        if not fp.is_file() or hashlib.sha256(fp.read_bytes()).hexdigest() != exp_hash:
            raise RuntimeError("File integrity check failed: " + rel)
    expected_vault = set(idx["f"].keys()) | {idx["m"], "index.dat"}
    for entry in _VAULT.iterdir():
        if entry.name not in expected_vault:
            raise RuntimeError("Unauthorized vault file detected: " + entry.name)

def _is_termux() -> bool:
    try:
        forced = os.environ.get("ESHU_MODE", "").strip().lower()
        if forced in ("termux", "android"):
            return True
        if forced in ("vps", "railway", "linux"):
            return False
        if os.environ.get("ESHU_VPS") == "1":
            return False
        if os.environ.get("TERMUX_VERSION") or "com.termux" in os.environ.get("PREFIX", ""):
            return True
        if sys.platform.startswith("android") or hasattr(sys, "getandroidapilevel"):
            return True
        return False
    except Exception:
        return False


def _runtime_base():
    # Prefer an explicit / writable directory. On Termux keep the private home
    # (scripts cannot be imported from shared storage); on VPS/Railway fall back
    # to the system temp dir or the project directory.
    for raw in (os.environ.get("ESHU_RUNTIME_DIR"),
                "/data/data/com.termux/files/home" if _is_termux() else None,
                tempfile.gettempdir(),
                str(_BASE)):
        if not raw:
            continue
        try:
            cand = Path(raw).expanduser().resolve()
            if cand.is_dir() and os.access(str(cand), os.W_OK):
                return cand
        except Exception:
            continue
    return Path(tempfile.gettempdir()).resolve()


def _main():
    _ad()
    if struct.calcsize("P") * 8 != 64:
        raise RuntimeError("64-bit Python required.")
    idx = json.loads(_unseal((_VAULT / "index.dat").read_bytes(), "index.dat").decode("utf-8"))
    _verify_tree(idx)
    _check_expiry(idx["exp"])
    termux = _is_termux()
    home = _runtime_base()
    rt = Path(tempfile.mkdtemp(prefix=".eshu_rt_", dir=str(home)))
    atexit.register(lambda: shutil.rmtree(rt, ignore_errors=True))
    try:
        (rt / "manifest.json").write_bytes(_unseal((_VAULT / idx["m"]).read_bytes(), "manifest.json"))
        for vid, real in idx["f"].items():
            if not termux and real.endswith(".so"):
                continue
            (rt / real).write_bytes(_unseal((_VAULT / vid).read_bytes(), real))
        for p in _BASE.iterdir():
            if p.name in ("vault", "eshu.py"):
                continue
            dst = rt / p.name
            if not dst.exists():
                try:
                    os.symlink(p, dst)
                except OSError:
                    if p.is_file():
                        shutil.copy2(p, dst)
        try:
            _req_src = rt / "eshu_requirements.txt"
            _req_dst = rt / "xnf_requirements.txt"
            if _req_src.is_file() and not _req_dst.exists():
                shutil.copy2(_req_src, _req_dst)
        except Exception:
            pass
        sys.path.insert(0, str(rt))
        os.chdir(str(_BASE))
        if termux:
            import xnf_guard as _g
            _g.verify()
            _g.ensure_requirements()
            _px = None
            try:
                import eshu_proxy as _px
                _px.install(_BASE)
            except Exception as _px_exc:
                _px = None
                print("Proxy init skipped:", _safe_msg(_px_exc), file=sys.stderr)
            import xnf_app as _a
            if _px is not None:
                try:
                    _px.patch_app(_a)
                except Exception as _app_exc:
                    print("Console setup skipped:", _safe_msg(_app_exc), file=sys.stderr)
            if hasattr(_a, "main"):
                return _a.main()
            return 0
        # ── VPS / Railway: pure-Python stack (no Android .so modules) ──
        print("ESHU CODEX · VPS mode · pure-Python runner/schema/protocol", flush=True)
        import vps_compat as _vc
        _vc.install(_BASE)
        import eshu_proxy as _px
        _px.install(_BASE)
        import xnf_app as _a
        try:
            _px.patch_app(_a)
        except Exception as _app_exc:
            print("Console setup skipped:", _safe_msg(_app_exc), file=sys.stderr)
        if hasattr(_a, "main"):
            return _a.main()
        return 0
    finally:
        shutil.rmtree(rt, ignore_errors=True)

if __name__ == "__main__":
    try:
        raise SystemExit(_main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        print("Startup error:", _safe_msg(exc), file=sys.stderr)
        raise SystemExit(1)
