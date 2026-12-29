# CyberShield AI (Cybershield)

Full-stack cyber threat detection & fraud protection platform.

> **Proprietary software.** Copyright © 2026 shadowx29 — all rights reserved. See [`LICENSE`](LICENSE). Unauthorised copies are locked and cannot run.

## Run on a new PC (fresh clone)

Requirements: Git, Docker (Engine or Docker Desktop) with Compose v2, and a licence key from the project owner. Docker must be running.

```bash
git clone https://github.com/shadowx29/cybershield.git
cd cybershield
./scripts/start.sh --license-key 'CS1....'
```

`start.sh` creates `.env` with fresh secrets, builds and starts MySQL, the Java API and the React frontend in Docker, waits until the app answers, and prints the admin password for the fresh database. Then open **http://localhost:8089** (or `http://<pc-ip>:8089` from another device on the same network).

- Key already saved at `~/.config/cybershield/selfhost.key` or `cybershield/.license-key`? Just run `./scripts/start.sh`.
- Regenerate `.env` with a new key/secrets: `./scripts/start.sh --force-env --license-key 'CS1....'`.
- Stop the app (database data is kept): `./scripts/start.sh --down`.
- Both `docker compose` and the older `docker-compose` work. If Docker says *permission denied*, run `sudo usermod -aG docker "$USER"`, log out and back in, then retry.
- Host ports `8089` (web app), `8082` (API) and `3307` (MySQL) must be free.

The script is just a wrapper around `scripts/selfhost-setup.sh` + `docker compose`; the manual steps are under [Setup](#setup-manual) below.

## Licence & anti-copy protection

- **Signed offline licence key — enforced by both backends.** The Java API and the Rust API require the same `LICENSE_KEY` (`CS1.<payload>.<signature>`, Ed25519). Only the public key is in this repo — the private key never is. Without a valid key every request other than `/health` and `/api/license` returns `403 UNLICENSED_COPY` (the Rust API also leaves its root `/` info page open), no admin account is seeded, and the frontend shows an **Unlicensed copy** lock screen.
- **Bound to the owner's machine and instance.** Keys can carry a `machine` claim (fingerprint of `/etc/machine-id`, mounted read-only into `java-app`) and an `instance` claim checked against `LICENSE_INSTANCE`, so even a leaked key does not work on another machine.
- **No built-in admin password.** On a fresh database the admin account is only seeded when `ADMIN_PASSWORD` is set in `.env`.
- **Issuing or renewing a key (owner only):**
  ```bash
  scripts/license-issue.sh --write-env .env    # binds to this machine, valid until 2100
  docker compose -f docker-compose.java.yml up -d java-app
  ```
  Options: `--licensee NAME`, `--days N`, `--expires EPOCH`, `--no-machine`, `--instance NAME`, `--key FILE`. The private key lives at `~/.config/cybershield/license-private.pem` (mode 600) — keep it safe, back it up, never commit or share it.
- **Letting other people self-host.** Issue a portable key that is not tied to your machine and share it with the person, together with the project:
  ```bash
  scripts/license-issue.sh --licensee "their-name" --no-machine --instance ""
  ```
  On their machine they clone the repo, run `./scripts/start.sh --license-key 'CS1....'` (creates `.env` with fresh JWT/admin secrets plus the key, builds and starts the stack) and open `http://localhost:8089`. They can create their own accounts on the Register page. The manual equivalent is `scripts/selfhost-setup.sh --license-key 'CS1....'` followed by `docker compose -f docker-compose.java.yml up -d --build`.
- **Letting other people use your running instance.** Registration is open, so anyone you share the link with can create an account at `/register`. Use a Cloudflare Tunnel (see below) to make your instance reachable from anywhere — a quick tunnel gives a temporary `*.trycloudflare.com` link, while a named tunnel token gives a stable URL.
- **Keep the GitHub repository private.** A licence gate stops casual copies from running; it cannot stop someone who already has the full source from editing out the check. Repo visibility is the first line of defence: GitHub → **Settings → General → Danger Zone → Change visibility → Private** (or use a token with *Administration: Read and write*). If you want only selected people to self-host, keep the repo private and share access with them individually; if it stays public, anyone who gets a portable key can run a copy.
- Self-check: `curl -s http://localhost:8089/api/license` → `{"valid":true,"licensee":"shadowx29",...}`, and `curl -s http://localhost:8089/health` → `"licensed":true`. (Rust API, when running: `curl -s http://localhost:8081/api/license`.)

## Stacks

| Stack | Ports | Start |
|---|---|---|
| **Frontend (React) + Java API + MySQL** | App **http://localhost:8089** · API `:8082` · DB `:3307` | `./scripts/start.sh --license-key 'CS1....'` (or `docker compose -f docker-compose.java.yml up -d --build`) |
| Rust API + Postgres (optional, kept) | API `:8081`, DB `:5432` | `docker compose -f docker-compose.rust.yml up -d --build` |

The frontend's nginx proxies `/api/*` and `/api/v1/ws/*` to the Java API, so the browser only talks to one origin. Frontend dependencies are installed and built with **Bun** (`bun install --frozen-lockfile`, `bun run build`); the lockfile is `frontend/bun.lock` — npm is not used.

## Setup (manual)

The easiest way is `./scripts/start.sh --license-key 'CS1....'` (see [Run on a new PC](#run-on-a-new-pc-fresh-clone)). To do it by hand:

**Self-hosting a copy (not the owner)** — generates `.env` with fresh `JWT_SECRET`, `ADMIN_PASSWORD` and the licence key:

```bash
scripts/selfhost-setup.sh --license-key 'CS1....'
docker compose -f docker-compose.java.yml up -d --build
```

**Owner on their own machine** — issues a key bound to this machine with the private key at `~/.config/cybershield/license-private.pem`:

```bash
scripts/license-issue.sh --write-env .env
docker compose -f docker-compose.java.yml up -d --build
```

Both backends **refuse to start without `JWT_SECRET`** — there is no default secret. Without a valid licence key the app starts in a locked state and refuses every API request, and no admin account is seeded. `ADMIN_PASSWORD` in `.env` only seeds the admin account on a **fresh** database (no default admin password exists).

## Cloudflare Tunnel (expose the web app publicly)

Cloudflare does not run Spring Boot/MySQL directly; a `cloudflared` tunnel publishes your local stack over Cloudflare HTTPS.

**Permanent (your own domain on Cloudflare):**
1. Cloudflare Zero Trust → **Networks → Tunnels → Create a tunnel** (Docker), copy the token
2. In `.env` set `TUNNEL_TOKEN=<token>` and `COOKIE_SECURE=true`, and point the tunnel's public hostname at `http://frontend:80` (port 80, HTTP origin — Cloudflare terminates TLS)
3. Run:
```bash
docker compose -f docker-compose.java.yml -f docker-compose.cloudflare.yml up -d --build
```

**Quick test without an account (temporary `trycloudflare.com` URL):**
```bash
docker compose -f docker-compose.java.yml up -d --build
docker run -d --name cybershield-tunnel --network cybershield_shield-java-network cloudflare/cloudflared:latest tunnel --no-autoupdate --protocol http2 --url http://frontend:80
sleep 12
docker logs cybershield-tunnel | grep trycloudflare
```
Copy the `https://<name>.z1.trycloudflare.com` URL from the logs (`--protocol http2` avoids QUIC/UDP DNS issues on some networks). Set `COOKIE_SECURE=true` in `.env` and recreate `java-app` if you want the cookie marked `Secure` over HTTPS. Stop the tunnel with `docker rm -f cybershield-tunnel`.

nginx uses `CF-Connecting-IP` when present so per-IP rate limiting still works behind the tunnel.

## Security

- JWT in `httpOnly; SameSite=Lax` cookie (add `Secure` with `COOKIE_SECURE=true` when serving over HTTPS) — JavaScript cannot read it
- Server-side token revocation on logout (`jti` denylist)
- BCrypt password hashing, real TOTP 2FA, role-based admin guard
- CORS echoes browser origin with credentials for local/preview/tunnel access; 25 MB upload cap; per-IP rate limiting

## CI

`.github/workflows/ci.yml` builds/tests the Java backend, builds the frontend, and builds both Docker images on every push.

Detailed docs: [`java/README.md`](java/README.md), [`rust/README.md`](rust/README.md).
