# CyberShield AI — Java Backend (Spring Boot)

Full Java port of the Rust backend, **running alongside it** — no Rust service was changed.

| Stack | Ports | Database |
|---|---|---|
| Rust (existing) | API `8081`, Postgres `5432` | `cybershield` |
| **Java (this)** | API `8082`, MySQL `3307` | `cybershield_java` |

## Run

```bash
# from the repository root
./scripts/start.sh --license-key 'CS1....'     # generates .env, builds and starts everything
# or manually, with .env already set up:
docker compose -f docker-compose.java.yml up -d --build
curl http://localhost:8082/health
```

Multi-stage Dockerfile: `maven:3.9-eclipse-temurin-17-alpine` (build) → `eclipse-temurin:17-jre-alpine` (runtime).
Migrations are applied from `src/main/resources/schema.sql` on startup (`java_users`, `java_events`, `java_revoked_tokens`, `java_reports`, `java_evidence`).

## Environment

| Var | Default | Description |
|---|---|---|
| `PORT` | `8080` (container) / `8082` (host) | HTTP port |
| `DATABASE_URL` | `jdbc:mysql://localhost:3307/cybershield_java?...` | MySQL JDBC connection |
| `DB_USER` / `DB_PASSWORD` | `cybershield` | DB credentials |
| `JWT_SECRET` | **required** | HMAC signing key — set in `.env` (`openssl rand -hex 32`) |
| `CORS_ORIGINS` | `http://localhost:3000,...` | Allowed CORS + WebSocket origins |
| `COOKIE_SECURE` | `false` | Set `true` only when serving over HTTPS |

Security notes: JWT is delivered as an `httpOnly; SameSite=Lax` cookie (never readable by JS; add `Secure` via `COOKIE_SECURE=true` when using HTTPS), logout revokes the token's `jti` server-side, X-Forwarded-For is trusted only from proxy peers, and multipart uploads are capped at 25 MB. The web app is currently served over plain HTTP on `:8089` — put a TLS proxy in front for production.

## Modules & endpoints

| Module | Prefix |
|---|---|
| Auth (register/login/profile/2FA TOTP/sessions/security score) | `/api/auth/*` |
| User dashboard + scan history | `/api/v1/dashboard`, `/api/v1/*/history` |
| AI fraud detection (0–100 score + explanations) | `/api/v1/fraud/*` |
| URL scanner | `/api/v1/url/*` |
| APK scanner | `/api/v1/apk/*` |
| QR scanner | `/api/v1/qr/*` |
| UPI/payment fraud | `/api/v1/payment/*` |
| Digital arrest (1930/112 guidance) | `/api/v1/digital-arrest/*` |
| Threat intelligence | `/api/v1/threat-intel/*` |
| Network monitoring | `/api/v1/network/*` |
| Digital forensics | `/api/v1/forensics/*` |
| Browser extension API | `/api/v1/browser/*` |
| AI screenshot/voice analysis | `/api/v1/ai-analysis/*` |
| Cybercrime reporting (real PDF download) | `/api/v1/report/*` |
| Learning centre (courses/quiz/CTF/certificates) | `/api/v1/learning/*` |
| Admin / SOC (403 for non-admins) | `/api/v1/admin/*` |
| WebSocket live alerts | `/api/v1/ws/alerts` |

Security: BCrypt password hashing, JWT (auth0 java-jwt, 24h), real TOTP 2FA (RFC 6238, base32 secrets), optional-JWT scan attribution, per-IP rate limiting (10/min on `/api/auth/*`, 100/min elsewhere), role-based admin guard.

## Quick test

```bash
B=http://localhost:8082
curl -X POST $B/api/auth/register -H 'Content-Type: application/json' \
  -d '{"username":"maya","email":"maya@example.com","password":"secret123"}'
TOKEN=$(curl -s -X POST $B/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username_or_email":"maya","password":"secret123"}' | jq -r .token)

curl -X POST $B/api/v1/fraud/analyze -H 'Content-Type: application/json' \
  -d '{"message":"URGENT! Send OTP immediately or account suspended"}'

curl -s $B/api/v1/dashboard -H "Authorization: Bearer $TOKEN"
```

2FA: `POST /api/auth/2fa/setup` → returns `secret` + `otpauth_url`; then
`POST /api/auth/2fa/enable` with `{"code":"123456"}`. After that, login requires `totp_code`.

## Source layout

```
src/main/java/com/cybershield/
├── Application.java              # bootstrap + /health
├── common/                       # Api, ApiException, Jwt, Totp, WebConfig (auth + rate-limit filters)
├── auth/AuthController.java      # auth, 2FA, dashboard, scan history
├── scanners/ScannersController.java   # fraud, URL, APK, QR, payment, digital arrest
├── security/SecurityController.java   # threat intel, network, forensics, browser, admin
└── security/AiReportLearningController.java # AI analysis, reporting (PDF), learning, WebSocket
```
