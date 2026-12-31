#!/usr/bin/env bash
# Issue a CyberShield AI licence key (format CS1.<payload>.<signature>).
#
# Run this on the copyright owner's machine only. It signs with the Ed25519 private key
# (~/.config/cybershield/license-private.pem, override with --key or LICENSE_PRIVATE_KEY).
# The matching public key is embedded in the Java backend; the private key must never be
# committed, pushed or shared.
#
# Usage:
#   scripts/license-issue.sh                          # print a key bound to this machine
#   scripts/license-issue.sh --write-env .env         # also save LICENSE_KEY into .env
#   scripts/license-issue.sh --licensee alice --no-machine --days 365 --write-env .env
#
# Options:
#   --licensee NAME       Licensee name recorded in the key (default: shadowx29)
#   --instance NAME       Instance claim (default: shadowx29-primary; "" to omit)
#   --machine-id FILE     Host machine-id file to bind to (default: /etc/machine-id)
#   --no-machine          Do not bind the key to this machine
#   --expires EPOCH       Expiry as Unix epoch seconds (default: 4102444800 = 2100-01-01)
#   --days N              Expire N days from now (overrides --expires)
#   --write-env FILE      Write LICENSE_KEY (and LICENSE_INSTANCE) into FILE, e.g. .env
#   --key FILE            Ed25519 private key PEM (default: ~/.config/cybershield/license-private.pem)
#   -h, --help            Show this help
set -euo pipefail

KEY="${LICENSE_PRIVATE_KEY:-$HOME/.config/cybershield/license-private.pem}"
LICENSEE="shadowx29"
INSTANCE="shadowx29-primary"
MACHINE_ID_FILE="/etc/machine-id"
BIND_MACHINE=1
EXPIRES="4102444800"
DAYS=""
WRITE_ENV=""

while [ $# -gt 0 ]; do
  case "$1" in
    --licensee)   LICENSEE="${2:?--licensee needs a value}"; shift 2 ;;
    --instance)   INSTANCE="${2-}"; shift 2 ;;
    --machine-id) MACHINE_ID_FILE="${2:?--machine-id needs a file}"; shift 2 ;;
    --no-machine) BIND_MACHINE=0; shift ;;
    --expires)    EXPIRES="${2:?--expires needs epoch seconds}"; DAYS=""; shift 2 ;;
    --days)       DAYS="${2:?--days needs a number}"; shift 2 ;;
    --write-env)  WRITE_ENV="${2:?--write-env needs a file}"; shift 2 ;;
    --key)        KEY="${2:?--key needs a file}"; shift 2 ;;
    -h|--help)    sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done

[ -f "$KEY" ] || {
  echo "Private key not found: $KEY" >&2
  echo "Generate one once with:" >&2
  echo "  mkdir -p ~/.config/cybershield && chmod 700 ~/.config/cybershield" >&2
  echo "  openssl genpkey -algorithm ed25519 -out \"$KEY\" && chmod 600 \"$KEY\"" >&2
  exit 1
}
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }

if [ "$BIND_MACHINE" = 0 ]; then
  echo "WARNING: --no-machine creates a portable key that works on any machine it is copied to." >&2
  echo "         Prefer machine binding and a short --days value, and keep the repository private." >&2
fi

NOW=$(date +%s)
if [ -n "$DAYS" ]; then EXPIRES=$((NOW + DAYS * 86400)); fi
[[ "$EXPIRES" =~ ^[0-9]+$ ]] || { echo "Expiry must be numeric" >&2; exit 2; }

MACHINE=""
if [ "$BIND_MACHINE" = 1 ]; then
  [ -r "$MACHINE_ID_FILE" ] || { echo "Cannot read $MACHINE_ID_FILE (use --no-machine to skip machine binding)" >&2; exit 1; }
  MID=$(tr -d '[:space:]' < "$MACHINE_ID_FILE")
  [ -n "$MID" ] || { echo "Empty machine id in $MACHINE_ID_FILE" >&2; exit 1; }
  # Must match LicenseService.machineFingerprint(): first 32 hex chars of SHA-256(machine-id)
  MACHINE=$(printf '%s' "$MID" | sha256sum | cut -c1-32)
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/cs-license.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

PAYLOAD_FILE="$TMP/payload.json"
LICENSEE="$LICENSEE" INSTANCE="$INSTANCE" MACHINE="$MACHINE" EXPIRES="$EXPIRES" NOW="$NOW" \
python3 - "$PAYLOAD_FILE" <<'PY'
import json, os, sys
p = {"product": "cybershield-ai", "licensee": os.environ["LICENSEE"]}
if os.environ["INSTANCE"]: p["instance"] = os.environ["INSTANCE"]
if os.environ["MACHINE"]:  p["machine"] = os.environ["MACHINE"]
p["iat"] = int(os.environ["NOW"])
p["exp"] = int(os.environ["EXPIRES"])
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(p, f, separators=(",", ":"), sort_keys=True)
PY

openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$PAYLOAD_FILE" -out "$TMP/sig.bin"
b64url() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
B64P=$(b64url < "$PAYLOAD_FILE")
B64S=$(b64url < "$TMP/sig.bin")
KEYSTR="CS1.$B64P.$B64S"

# Self-check the signature with the public half before handing the key out
openssl pkey -in "$KEY" -pubout -out "$TMP/pub.pem" 2>/dev/null
openssl pkeyutl -verify -pubin -inkey "$TMP/pub.pem" -rawin -in "$PAYLOAD_FILE" -sigfile "$TMP/sig.bin" >/dev/null 2>&1 || {
  echo "Signature self-check failed — key not issued" >&2; exit 1; }

EXP_HUMAN=$(date -u -d "@$EXPIRES" +%F 2>/dev/null || echo "$EXPIRES")
BOUND=$([ -n "$MACHINE" ] && echo "yes ($MACHINE)" || echo "no")
echo "Licence for '$LICENSEE' | machine-bound: $BOUND | expires: $EXP_HUMAN ($EXPIRES)" >&2

if [ -n "$WRITE_ENV" ]; then
  touch "$WRITE_ENV"
  { grep -vE '^(LICENSE_KEY|LICENSE_INSTANCE)=' "$WRITE_ENV" || true; } > "$TMP/env.new"
  printf 'LICENSE_KEY=%s\n' "$KEYSTR" >> "$TMP/env.new"
  if [ -n "$INSTANCE" ]; then printf 'LICENSE_INSTANCE=%s\n' "$INSTANCE" >> "$TMP/env.new"; fi
  cat "$TMP/env.new" > "$WRITE_ENV"
  echo "Updated $WRITE_ENV (LICENSE_KEY, LICENSE_INSTANCE). Restart java-app to apply." >&2
else
  printf '%s\n' "$KEYSTR"
fi
