# CyberShield AI — Rust Backend

AI-powered cyber threat detection & fraud protection backend built with **Axum**, **SQLx**, and **PostgreSQL (Docker)**.

## Features (15 modules)

| # | Module | Endpoints prefix |
|---|--------|------------------|
| 1 | AI fraud detection (risk score 0–100 + explanations) | `/api/v1/fraud/*` |
| 2 | URL scanner (phishing, lookalike, shorteners, SSL/DNS) | `/api/v1/url/*` |
| 3 | APK scanner (permissions, manifest, secrets, signature) | `/api/v1/apk/*` |
| 4 | QR scanner (content analysis, UPI payment QR check) | `/api/v1/qr/*` |
| 5 | UPI / payment fraud analysis | `/api/v1/payment/*` |
| 6 | Digital arrest protection (Indian cybercrime context) | `/api/v1/digital-arrest/*` |
| 7 | Threat intelligence (IP / domain / hash lookups) | `/api/v1/threat-intel/*` |
| 8 | Network monitoring + alerts | `/api/v1/network/*` |
| 9 | Digital forensics (incidents, evidence, chain of custody) | `/api/v1/forensics/*` |
| 10 | Browser extension API | `/api/v1/browser/*` |
| 11 | AI screenshot / voice analysis | `/api/v1/ai-analysis/*` |
| 12 | Cybercrime reporting (1930 / 112 guidance) | `/api/v1/report/*` |
| 13 | Learning centre (courses, quizzes, CTF, certificates) | `/api/v1/learning/*` |
| 14 | User dashboard & profile (incl. **real TOTP 2FA**) | `/api/auth/*`, `/api/v1/dashboard` |
| 15 | Admin / SOC dashboard | `/api/v1/admin/*` |

- WebSocket live alerts: `GET /api/v1/ws/alerts`
- Health check: `GET /health`
- Incident report PDF download: `GET /api/v1/report/:id/pdf` (real PDF file)
- Per-IP rate limiting: 10 req/min on `/api/auth/*`, 100 req/min elsewhere (returns `429`)

## Run with Docker (recommended)

PostgreSQL runs in a Docker container — no host PostgreSQL needed.

```bash
# from the repository root (needs .env with JWT_SECRET and LICENSE_KEY)
docker compose -f docker-compose.rust.yml up -d --build
curl http://localhost:8081/health
```

The backend automatically applies `migrations/001_init.sql` on startup.

> Note: the compose stack binds host ports `5432` and `8081`. Stop any local
> dev server (`pkill -f '^./target/debug/cybershield-rust'`) and the standalone
> `cybershield-pg` container first if they are running.

## Run locally (dev)

Requires a PostgreSQL container on `localhost:5432`:

```bash
docker run -d --name cybershield-pg -p 5432:5432 \
  -e POSTGRES_USER=cybershield -e POSTGRES_PASSWORD=cybershield \
  -e POSTGRES_DB=cybershield postgres:16-alpine

cd rust
export DATABASE_URL=postgres://cybershield:cybershield@localhost:5432/cybershield
cargo run   # listens on 0.0.0.0:8081
```

> `DATABASE_URL` is required at **compile time** — sqlx `query!` macros validate every SQL statement against the live schema.
> After changing any SQL or schema, regenerate the offline metadata so Docker builds work without a database:
> ```bash
> DATABASE_URL=postgres://cybershield:cybershield@localhost:5432/cybershield cargo sqlx prepare
> ```
> The generated `.sqlx/` directory is used automatically when `SQLX_OFFLINE=true` (set in the Dockerfile).

## Environment variables

| Var | Default | Description |
|-----|---------|-------------|
| `DATABASE_URL` | — | Postgres connection string (required) |
| `JWT_SECRET` | **required** | HMAC secret — set in `.env` (`openssl rand -hex 32`) |
| `CORS_ORIGINS` | `https://localhost,...` | Allowed browser origins (also gates WebSocket upgrades) |
| `PORT` | `8081` | HTTP listen port |
| `RUST_LOG` | `info` | tracing level |
| `RATE_LIMIT_AUTH` | `10` | Requests/min per IP on `/api/auth/*` |
| `RATE_LIMIT_API` | `100` | Requests/min per IP on the rest of the API |

## Quick test

```bash
# Register + login
curl -X POST localhost:8081/api/auth/register -H 'Content-Type: application/json' \
  -d '{"username":"alice","email":"a@b.com","password":"secret123"}'
TOKEN=$(curl -s -X POST localhost:8081/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username_or_email":"alice","password":"secret123"}' | jq -r .token)

# Fraud analysis
curl -X POST localhost:8081/api/v1/fraud/analyze -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"message":"URGENT! Send money immediately to avoid suspension"}'

# URL scan
curl -X POST localhost:8081/api/v1/url/scan -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://free-bank-login.tk/verify"}'

# Two-factor authentication (TOTP)
curl -X POST localhost:8081/api/auth/2fa/setup -H "Authorization: Bearer $TOKEN"
# → returns `secret` and `otpauth_url`; scan it with Google Authenticator / Authy,
#   then enable with the 6-digit code:
curl -X POST localhost:8081/api/auth/2fa/enable -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"code":"123456"}'
# From now on login requires "totp_code": "123456"

# Incident report PDF
RID=$(curl -s -X POST localhost:8081/api/v1/report/incident -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"report_type":"fraud","title":"Test","description":"Test","severity":"low"}' | jq -r .report_id)
curl -OJ localhost:8081/api/v1/report/$RID/pdf -H "Authorization: Bearer $TOKEN"
```

## Tests

11 tests (2 unit + 9 integration) covering auth, TOTP 2FA, fraud scoring, URL
scanning, admin access control, rate limiting, and real PDF output. They need a
live Postgres (`DATABASE_URL`):

```bash
export DATABASE_URL=postgres://cybershield:cybershield@localhost:5432/cybershield
cargo test            # or: SQLX_OFFLINE=true cargo test
```

## Architecture

```
src/
├── lib.rs             # app state + axum router (~107 endpoints), rate-limit middleware
├── main.rs            # bootstrap: env, DB pool, migrations, server
├── routes/            # one file per feature module
├── services/          # detection engines (scam patterns, URL risk, etc.)
├── middleware/        # JWT auth, rate limiting
├── models/            # request/response types
├── utils/             # crypto (argon2, JWT, sha256), validation, response helpers
└── tests/integration.rs  # HTTP integration tests
```

Stack: axum 0.7 · sqlx 0.7 (compile-checked SQL) · tokio · argon2 · jsonwebtoken · totp-rs (2FA) · rustls · rqrr (QR) · printpdf · reqwest.
