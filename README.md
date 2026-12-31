# ESHU CODEX — VPS / Railway / Termux

`eshu.py` starts the ESHU CODEX web control panel (`index.html` + `/api/*`) and
automatically exposes it publicly:

- **Railway**: uses the Railway-generated domain (`RAILWAY_PUBLIC_DOMAIN` /
  `RAILWAY_STATIC_URL`) and binds to `PORT`.
- **VPS / any Linux server**: starts a Cloudflare Quick Tunnel
  (`https://*.trycloudflare.com`) automatically if `cloudflared` is installed,
  or downloads the official static `cloudflared` binary for Linux amd64/arm64.
  You can also set `CLOUDFLARE_TUNNEL_TOKEN` for a named tunnel, or set
  `ESHU_PUBLIC_URL` to advertise an existing reverse-proxy URL.
- **Termux / Android**: keeps using the original sealed Android modules.

## Files

| File | Role |
| --- | --- |
| `eshu.py` | Loader / entry point; selects Termux `.so` stack or pure-Python VPS stack |
| `vault/` | Sealed runtime (including `eshu_proxy.py`, the web console/API) |
| `index.html` | Web control panel |
| `constants.py`, `protocol.py`, `proxy.py`, `resilience.py` | Pure-Python game protocol + proxy transports |
| `runner.py`, `schema.py` | Pure-Python async match runner + SQLite schema |
| `vps_compat.py` | Bridges the pure-Python modules into the sealed console (`xnf_*`) |
| `Dockerfile`, `railway.json`, `Procfile`, `nixpacks.toml` | Deployment files |

## Run on a VPS

```bash
pip install -r requirements.txt
python3 eshu.py
```

The console prints:

```
LOCAL URL   -> http://127.0.0.1:8000
PUBLIC URL  -> https://xxxx.trycloudflare.com
```

Environment variables:

- `PORT` / `ESHU_WEB_PORT` — HTTP port (default 8000)
- `ESHU_WEB_HOST` — bind host (default `0.0.0.0`)
- `ESHU_NO_TUNNEL=1` — don't start Cloudflare tunnel
- `ESHU_PUBLIC_URL` — advertise a fixed public URL
- `CLOUDFLARE_TUNNEL_TOKEN` — run a named Cloudflare tunnel
- `ESHU_RUNTIME_DIR` — writable directory for the temporary runtime
- `ESHU_MODE=vps` — force pure-Python mode (default auto-detected)

## Deploy on Railway

1. Push this folder to a GitHub repository.
2. Create a Railway project from the repo; it detects `Dockerfile` /
   `railway.json`.
3. Railway injects `PORT` and a public domain automatically. Open
   `https://<your-domain>` (also shown in logs and `/api/status`).

### Railway vault bootstrap

The sealed `vault/` folder is required at `/app/vault/index.dat`. A copy is
also shipped as `bin/vault_bundle.tar.gz`. `bin/start_railway.py` (the Docker
`CMD`) restores `vault/` automatically if an upload dropped it, then starts
`eshu.py`. Make sure the `bin/` folder is included when you push/deploy.

If you see `No such file or directory: '/app/vault/index.dat'`, the deployment
was built from an upload that omitted both `vault/` and `bin/vault_bundle.tar.gz`;
commit the whole project (including `bin/`) and redeploy.
