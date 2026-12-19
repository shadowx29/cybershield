# CyberShield AI (Cybershield)

Full-stack cyber threat detection & fraud protection platform.

## Stacks

| Stack | Ports | Start |
|---|---|---|
| **Frontend (React) + Java API + Postgres** | App **https://localhost:8443** · `http://localhost:3000` redirects there · API `:8082` · DB `:5433` | `sg docker -c 'docker compose -f docker-compose.java.yml up -d --build'` |
| Rust API + Postgres (optional, kept) | API `:8081`, DB `:5432` | `sg docker -c 'docker compose -f docker-compose.rust.yml up -d --build'` |

The frontend's nginx proxies `/api/*` and `/api/v1/ws/*` to the Java API, so the browser only talks to one origin.

## Setup (required)

```bash
cp .env.example .env
# generate a real secret and put it in .env:
openssl rand -hex 32
```

Both backends **refuse to start without `JWT_SECRET`** — there is no default secret.

## Security

- JWT in `httpOnly; Secure; SameSite=Lax` cookie — JavaScript cannot read it
- Server-side token revocation on logout (`jti` denylist)
- BCrypt password hashing, real TOTP 2FA, role-based admin guard
- Allowlisted CORS + WebSocket origins (no wildcard)
- `X-Forwarded-For` trusted only from proxy peers; per-IP rate limiting
- 25 MB upload cap, HTTPS with HSTS/security headers (self-signed dev cert — replace in production)

## CI

`.github/workflows/ci.yml` builds/tests the Java backend, builds the frontend, and builds both Docker images on every push.

Detailed docs: [`java/README.md`](java/README.md), [`rust/README.md`](rust/README.md).
