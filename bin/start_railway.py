#!/usr/bin/env python3
"""Railway / VPS entrypoint for ESHU CODEX.

Some Railway upload paths (manual GitHub upload, ignore rules, or binary
filters) drop the sealed ``vault/`` directory, which leaves the container with
no ``/app/vault/index.dat``.  A copy of the sealed vault ships next to this
script as ``bin/vault_bundle.tar.gz``; restore it before handing control to the
real loader ``eshu.py``.
"""
from __future__ import annotations

import os
import runpy
import shutil
import sys
import tarfile
from pathlib import Path

BIN_DIR = Path(__file__).resolve().parent
BASE = BIN_DIR.parent
VAULT = BASE / "vault"
BUNDLE = BIN_DIR / "vault_bundle.tar.gz"


def ensure_vault() -> bool:
    """Extract the sealed vault bundle when ``vault/index.dat`` is absent."""
    if (VAULT / "index.dat").is_file():
        return False
    if not BUNDLE.is_file():
        raise RuntimeError(
            "Sealed vault is missing and fallback bundle was not found: "
            f"{BUNDLE}. Upload the complete project including bin/ and vault/."
        )
    if VAULT.exists():
        shutil.rmtree(VAULT, ignore_errors=True)
    VAULT.mkdir(parents=True, exist_ok=True)
    restored = 0
    with tarfile.open(BUNDLE, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            parts = Path(member.name).parts
            if not parts or parts[0] != "vault" or len(parts) != 2:
                continue
            name = parts[1]
            if name in ("", ".", "..") or "/" in name or "\\" in name:
                continue
            src = tf.extractfile(member)
            if src is None:
                continue
            dst = VAULT / name
            with src, open(dst, "wb") as out:
                shutil.copyfileobj(src, out)
            restored += 1
    if not (VAULT / "index.dat").is_file():
        raise RuntimeError("Vault bundle did not contain vault/index.dat.")
    print(f"[bootstrap] Restored sealed vault from bundle ({restored} files).", flush=True)
    return True


def main() -> int:
    ensure_vault()
    os.chdir(str(BASE))
    if str(BASE) not in sys.path:
        sys.path.insert(0, str(BASE))
    if "--prepare-only" in sys.argv[1:]:
        return 0
    sys.argv = [str(BASE / "eshu.py"), *sys.argv[1:]]
    runpy.run_path(str(BASE / "eshu.py"), run_name="__main__")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        print("Startup error:", exc, file=sys.stderr)
        raise SystemExit(1)
