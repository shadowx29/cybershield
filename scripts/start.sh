#!/usr/bin/env bash
# One-command start for CyberShield AI on a fresh clone (Java API + MySQL + React).
#
# Usage:
#   scripts/start.sh --license-key 'CS1....'
#   LICENSE_KEY='CS1....' scripts/start.sh
#   scripts/start.sh --license-file ~/.config/cybershield/selfhost.key
#
# Options:
#   --license-key KEY     Licence key issued by the project owner
#   --license-file FILE   Read the licence key from a file
#   --force-env           Regenerate .env with new secrets and this licence key
#   --no-build            Start existing images without rebuilding
#   --down                Stop and remove the containers (database data is kept)
#   -h, --help            Show this help
#
# If .env is missing, the licence key is taken from --license-key, --license-file,
# LICENSE_KEY / LICENSE_KEY_FILE, ~/.config/cybershield/selfhost.key or ./.license-key
# (first one found). If .env already exists it is kept as-is.
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SELF_DIR/.." && pwd)"
SELF="$SELF_DIR/$(basename "$0")"
ORIG_ARGS=("$@")

usage() {
  awk 'NR > 1 { if (/^#/) { sub(/^# ?/, ""); print } else { exit } }' "$0"
}

KEY="${LICENSE_KEY:-}"
KEY_FILE="${LICENSE_KEY_FILE:-}"
FORCE_ENV=0
DO_BUILD=1
DO_DOWN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --license-key)
      [ $# -ge 2 ] || { echo "--license-key needs a value" >&2; exit 2; }
      KEY="$2"; KEY_FILE=""; shift 2 ;;
    --license-file)
      [ $# -ge 2 ] || { echo "--license-file needs a value" >&2; exit 2; }
      KEY_FILE="$2"; KEY=""; shift 2 ;;
    --force-env) FORCE_ENV=1; shift ;;
    --no-build)  DO_BUILD=0; shift ;;
    --down)      DO_DOWN=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done

cd "$ROOT"
[ -f docker-compose.java.yml ] || { echo "Run this from inside the CyberShield project folder (docker-compose.java.yml not found in $ROOT)." >&2; exit 1; }

# --- Docker & Compose checks -------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is not installed (or not on PATH)." >&2
  echo "Install Docker Engine or Docker Desktop, then run this script again." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  # If we are in the docker group but the group is not active in this shell
  # (common right after 'usermod -aG docker'), re-run ourselves through sg.
  if [ "${CYBERSHIELD_SG_REEXEC:-0}" != 1 ] && [ "$(id -u)" != 0 ] \
     && id -nG 2>/dev/null | tr ' ' '\n' | grep -qx docker \
     && command -v sg >/dev/null 2>&1; then
    export CYBERSHIELD_SG_REEXEC=1
    QUOTED=""
    if [ "${#ORIG_ARGS[@]}" -gt 0 ]; then
      for a in "${ORIG_ARGS[@]}"; do QUOTED="$QUOTED $(printf '%q' "$a")"; done
    fi
    exec sg docker -c "$(printf '%q' "$SELF")$QUOTED"
  fi
  echo "Cannot talk to the Docker daemon:" >&2
  docker info 2>&1 | sed -n '1,4p' >&2 || true
  echo "  - Is Docker running? (e.g. 'sudo systemctl start docker', or open Docker Desktop)" >&2
  echo "  - Permission denied? Run: sudo usermod -aG docker \"\$USER\"  then log out and back in." >&2
  exit 1
fi

if docker compose version >/dev/null 2>&1; then
  COMPOSE_KIND=plugin
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE_KIND=legacy
else
  echo "Docker Compose is not installed (need 'docker compose' or 'docker-compose')." >&2
  echo "See https://docs.docker.com/compose/install/" >&2
  exit 1
fi

compose() {
  if [ "$COMPOSE_KIND" = plugin ]; then
    docker compose "$@"
  else
    docker-compose "$@"
  fi
}

if [ "$DO_DOWN" = 1 ]; then
  compose -f docker-compose.java.yml down
  echo "CyberShield stopped (database data kept in the Docker volume)."
  exit 0
fi

# --- Licence key & .env ------------------------------------------------------
if [ -z "$KEY" ] && [ -n "$KEY_FILE" ]; then
  [ -f "$KEY_FILE" ] || { echo "Licence file not found: $KEY_FILE" >&2; exit 1; }
  KEY="$(tr -d '[:space:]' < "$KEY_FILE")"
fi
if [ -z "$KEY" ]; then
  for candidate in "${HOME:-}/.config/cybershield/selfhost.key" "$ROOT/.license-key"; do
    if [ -f "$candidate" ]; then
      KEY="$(tr -d '[:space:]' < "$candidate")"
      break
    fi
  done
fi

FRESH_ENV=0
if [ ! -f .env ] || [ "$FORCE_ENV" = 1 ]; then
  if [ -z "$KEY" ]; then
    cat >&2 <<'EOF'
No licence key found.

CyberShield needs a licence key (CS1.<payload>.<signature>) from the project owner.
Pass it with:
  ./scripts/start.sh --license-key 'CS1....'
or save it in ~/.config/cybershield/selfhost.key or ./.license-key and run:
  ./scripts/start.sh
EOF
    exit 1
  fi
  case "$KEY" in
    CS1.*.*) ;;
    *) echo "That does not look like a CyberShield licence key (expected CS1.<payload>.<signature>)." >&2; exit 1 ;;
  esac
  if [ "$FORCE_ENV" = 1 ]; then
    bash scripts/selfhost-setup.sh --license-key "$KEY" --force >/dev/null
  else
    bash scripts/selfhost-setup.sh --license-key "$KEY" >/dev/null
  fi
  FRESH_ENV=1
fi

if ! grep -q '^LICENSE_KEY=CS1\.' .env; then
  echo "Warning: .env has no valid LICENSE_KEY — the app will start locked until you add one." >&2
fi
if ! grep -q '^JWT_SECRET=.' .env; then
  echo "Warning: .env has no JWT_SECRET — the Java API will refuse to start." >&2
fi

# --- Build & start -----------------------------------------------------------
echo "==> Starting CyberShield (the first build can take a few minutes)..."
if [ "$DO_BUILD" = 1 ]; then
  if ! compose -f docker-compose.java.yml up -d --build; then
    echo >&2
    echo "Docker Compose failed to start the stack." >&2
    echo "If a port is already in use: the app needs host ports 8089, 8082 and 3307 to be free." >&2
    exit 1
  fi
else
  if ! compose -f docker-compose.java.yml up -d; then
    echo >&2
    echo "Docker Compose failed to start the stack. Are host ports 8089, 8082 and 3307 free?" >&2
    exit 1
  fi
fi

# --- Wait until the app answers ---------------------------------------------
URL="http://localhost:8089"
if command -v curl >/dev/null 2>&1; then
  echo "==> Waiting for the app at $URL ..."
  READY=0
  i=0
  while [ "$i" -lt 90 ]; do
    API_CODE="$(curl -s -m 3 -o /dev/null -w '%{http_code}' "$URL/api/license" 2>/dev/null || true)"
    WEB_CODE="$(curl -s -m 3 -o /dev/null -w '%{http_code}' "$URL/" 2>/dev/null || true)"
    if [ "$API_CODE" = "200" ] && [ "$WEB_CODE" = "200" ]; then
      READY=1
      break
    fi
    i=$((i + 1))
    sleep 2
  done
  if [ "$READY" != 1 ]; then
    echo "The stack did not become ready within 3 minutes. Recent logs:" >&2
    compose -f docker-compose.java.yml ps >&2 || true
    compose -f docker-compose.java.yml logs --tail 30 >&2 || true
    exit 1
  fi

  LIC="$(curl -s -m 5 "$URL/api/license" || true)"
  if ! printf '%s' "$LIC" | grep -q '"valid":true'; then
    echo "Licence check failed: ${LIC:-<no response>}" >&2
    echo "The app is running but locked. Fix LICENSE_KEY in .env, then run:" >&2
    echo "  docker compose -f docker-compose.java.yml up -d --force-recreate java-app" >&2
    exit 1
  fi
else
  sleep 8
fi

# --- Summary -----------------------------------------------------------------
echo
echo "CyberShield is running: $URL"
echo "  API health:  $URL/health"
if [ "$FRESH_ENV" = 1 ]; then
  ADMIN_PW="$(sed -n 's/^ADMIN_PASSWORD=//p' .env | tail -n 1)"
  if [ -n "$ADMIN_PW" ]; then
    echo "  Admin login: admin / $ADMIN_PW"
    echo "               (stored in .env; changing ADMIN_PASSWORD there and restarting resets the admin login)"
  fi
else
  echo "  Admin login: admin / the ADMIN_PASSWORD in .env"
  echo "               (view: grep '^ADMIN_PASSWORD=' .env; edit it and restart java-app to reset)"
fi
echo "  Register a new account at $URL/register"
echo "  Logs:  docker compose -f docker-compose.java.yml logs -f"
echo "  Stop:  ./scripts/start.sh --down"
