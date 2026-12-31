ESHU CODEX TERMUX / VPS / RAILWAY CONSOLE
=========================================

Install (Termux):
  pkg update -y
  pkg install python -y
  pip install requests urllib3 pycryptodome

Run:
  python eshu.py

Web Control Panel (automatic):
  Starting eshu.py automatically serves index.html and the full /api/*
  control backend on port 8000 (override with ESHU_WEB_PORT or PORT).
  - Termux:       http://localhost:8000
  - VPS:          http://YOUR_SERVER_IP:8000
  - Railway:      open the Railway generated domain (PORT is used automatically)
  - VPS public:   Cloudflare Quick Tunnel starts automatically and prints
                  https://<random>.trycloudflare.com (set ESHU_NO_TUNNEL=1 to
                  disable, CLOUDFLARE_TUNNEL_TOKEN for a named tunnel, or
                  ESHU_PUBLIC_URL to advertise a fixed URL).
  Bind address can be changed with ESHU_WEB_HOST (default 0.0.0.0).
  On a server/VPS/Railway without an interactive terminal, eshu.py stays alive
  in web-console mode; press Ctrl+C to stop.

Web endpoints:
  GET  /                  -> index.html control panel
  GET  /api/status        -> live counts, balance, proxies, active run, config
  POST /api/start         -> start continuous session {map_code, matches, match_time, delay, concurrency}
  POST /api/stop          -> stop the active continuous session
  GET/POST /api/proxies   -> list / add / remove / toggle auto proxy / fetch now
  GET  /api/logs          -> structured live logs (?since=&limit=)
  GET/POST /api/accounts  -> paged account pool / merge or replace import
  GET  /api/runs          -> recent session history

Files:
  - eshu.py               -> ESHU CODEX loader + built-in web server
  - index.html            -> Web control panel (mutable, served live)
  - vault/                -> Sealed runtime modules
  - runner.py / schema.py -> Pure-Python VPS/Railway match runner + SQLite schema
  - protocol.py / constants.py / proxy.py / resilience.py -> Pure-Python stack
  - vps_compat.py         -> Bridges pure stack to the sealed console on VPS
  - Dockerfile / railway.json / Procfile -> VPS + Railway deployment
  - accounts.json         -> Saved accounts (auto loaded on run)
  - accounts.txt          -> Manual accounts (UID:PASSWORD per line)
  - eshu_requirements.txt -> Python dependencies
  - eshu_state.json       -> Persistent counters, strikes, config and run history

Menu options (interactive terminal):
  [1] GENERATE ACCOUNT  (prompt: EST ACCOUNT CREATE MADBEKU ▸ )
  [2] TOTAL ACCOUNT
  [3] REGION SELECT
  [4] MAP CODE
  [5] MATCH COUNT
  [6] START MATCH + AUTO GUEST
  [7] DELETE ACC
  [0] EXIT

Live console:
  - Permanent dashboard with a bordered status strip, live counters, config
    summary and process log:
      Total Account Joined
      Total Like Given
      Total Point Earned
      Total Guest Account Created
  - ALL-AT-ONCE ENGINE: every saved account launches together in ONE parallel
    wave on the selected map (no 10-slot slicing, no 5-map fan-out). MATCH
    COUNT repeats the full wave for the configured number of rounds (1..1000)
    in both the console and the web panel (POST /api/start with "matches": N;
    concurrency 0 = ALL accounts).
  - Compiled runner login/join gates are widened so the whole pool can log in
    and join the match at the same time and earn points every round. External
    server-side limits (for example HTTP 429 or MajorLogin/JWT rejections)
    still depend on the game servers and your proxy pool.
  - AUTO BALANCE is OFF by default. Optional env: ESHU_NO_AUTO_BALANCE=0 to
    re-enable it as an extreme-pressure guard (it pauses the launch until
    resources return to NORMAL, it never slices the account pool).
    Optional env: ESHU_CONCURRENCY=100000 (default ALL),
    ESHU_MAX_GUEST_WORKERS=6, ESHU_BALANCE_POLL=1.0 (sample seconds).
  - Match runs and guest generation run together: guest generation starts
    when matches start and stops when matches stop. The guest generation
    prompt is: EST ACCOUNT CREATE MADBEKU ▸
  - Every new guest account is branded Eshu / ESHU CODEX AURA, joins the
    match automatically and sends likes continuously.
  - Accounts are removed automatically from accounts.json after 3 failed
    MajorLogin/JWT authentication attempts.
  - Proxy pool uses supplied proxies first, then validated auto-fetched
    proxies when needed; auto refill can be toggled from the web panel.

Notes:
  - Termux uses the sealed Android modules; VPS/Railway auto-switches to the
    pure-Python stack (runner.py, schema.py, protocol.py, proxy.py).
  - Existing accounts in accounts.json/accounts.txt load automatically at run.
  - index.html, eshu_state.json, proxies.txt and accounts.json are mutable
    root files and are never overwritten by deployment.
