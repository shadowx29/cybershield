# CyberShield AI (Cybershield)

Full-stack cyber threat detection & fraud protection platform.

## Stacks

| Stack | Ports | Start |
|---|---|---|
| **Frontend (React) + Java API + MySQL** | App **http://localhost:8089** · API `:8082` · DB `:3307` | `sg docker -c 'docker compose -f docker-compose.java.yml up -d --build'` |
| Rust API + Postgres (optional, kept) | API `:8081`, DB `:5432` | `sg docker -c 'docker compose -f docker-compose.rust.yml up -d --build'` |

The frontend's nginx proxies `/api/*` and `/api/v1/ws/*` to the Java API, so the browser only talks to one origin.

## Setup (required)

```bash
cp .env.example .env
# generate a real secret and put it in .env:
openssl rand -hex 32
```

Both backends **refuse to start without `JWT_SECRET`** — there is no default secret.

## Cloudflare Tunnel (expose the web app publicly)

Cloudflare does not run Spring Boot/MySQL directly; a `cloudflared` tunnel publishes your local stack over Cloudflare HTTPS.

**Permanent (your own domain on Cloudflare):**
1. Cloudflare Zero Trust → **Networks → Tunnels → Create a tunnel** (Docker), copy the token
2. In `.env` set `TUNNEL_TOKEN=<token>` and `COOKIE_SECURE=true`, and point the tunnel's public hostname at `http://frontend:80` (port 80, HTTP origin — Cloudflare terminates TLS)
3. Run:
```bash
sg docker -c 'docker compose -f docker-compose.java.yml -f docker-compose.cloudflare.yml up -d --build'
```

**Quick test without an account (temporary `trycloudflare.com` URL):**
```bash
sg docker -c 'docker compose -f docker-compose.java.yml up -d --build'
sg docker -c 'docker run -d --name cybershield-tunnel --network cybershield_shield-java-network cloudflare/cloudflared:latest tunnel --no-autoupdate --protocol http2 --url http://frontend:80'
sleep 12
sg docker -c 'docker logs cybershield-tunnel' | grep trycloudflare
```
Copy the `https://<name>.z1.trycloudflare.com` URL from the logs (`--protocol http2` avoids QUIC/UDP DNS issues on some networks). Set `COOKIE_SECURE=true` in `.env` and recreate `java-app` if you want the cookie marked `Secure` over HTTPS. Stop the tunnel with `sg docker -c 'docker rm -f cybershield-tunnel'`.

nginx uses `CF-Connecting-IP` when present so per-IP rate limiting still works behind the tunnel.

## Security

- JWT in `httpOnly; SameSite=Lax` cookie (add `Secure` with `COOKIE_SECURE=true` when serving over HTTPS) — JavaScript cannot read it
- Server-side token revocation on logout (`jti` denylist)
- BCrypt password hashing, real TOTP 2FA, role-based admin guard
- CORS echoes browser origin with credentials for local/preview/tunnel access; 25 MB upload cap; per-IP rate limiting

## CI

`.github/workflows/ci.yml` builds/tests the Java backend, builds the frontend, and builds both Docker images on every push.

Detailed docs: [`java/README.md`](java/README.md), [`rust/README.md`](rust/README.md).
