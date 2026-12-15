#!/usr/bin/env bash
#
# End-to-end smoke test for api.raetia.swiss. Uses a pre-provisioned sentinel
# tenant + key so we never pile up DB rows across runs — each run appends one
# sign event to the chain. CI runs this after every successful deploy; the job
# fails red if any step does not behave as expected.
#
# Required environment:
#   SMOKE_URL         — base URL (e.g. https://api.raetia.swiss)
#   SMOKE_WRITE_KEY   — service write key (prefer a smoke-scoped one; main key OK for PoC)
#   SMOKE_TENANT_ID   — sentinel tenant uuid (created once via scripts/smoke-bootstrap.sh)
#   SMOKE_KEY_ID      — sentinel key uuid    (ditto)
#
# Exit codes:
#   0 — all checks passed
#   1 — a check failed; stdout shows which one

set -euo pipefail

: "${SMOKE_URL:?SMOKE_URL must be set}"
: "${SMOKE_WRITE_KEY:?SMOKE_WRITE_KEY must be set}"
: "${SMOKE_TENANT_ID:?SMOKE_TENANT_ID must be set}"
: "${SMOKE_KEY_ID:?SMOKE_KEY_ID must be set}"

API="${SMOKE_URL%/}"

# A note on logging: we deliberately DO NOT print SMOKE_WRITE_KEY or any response
# body that might carry secrets. Only status checks and short hashes.
mask() { printf '%s' "${1:0:4}…${1: -4}"; }

step() { printf '\n=== %s ===\n' "$1"; }

# --- 1. service health --------------------------------------------------------
step "1. /health"
HEALTH=$(curl -sf --max-time 10 "$API/health")
# Accept any of: {"status":"healthy"|"ok"} or {"ok":true}. db:false is still red.
echo "$HEALTH" | jq -e '
  (.status == "healthy" or .status == "ok" or .ok == true)
  and ((.db | not) or .db == true)
' >/dev/null \
  || { echo "ERROR: /health did not return a healthy shape"; echo "$HEALTH"; exit 1; }
echo "ok ($HEALTH)"

# --- 2. upstream GLEIF reachable ---------------------------------------------
step "2. GLEIF api.gleif.org reachable"
# We use the GLEIF Foundation's own LEI as the sentinel subject. The shape
# we require is: 200, data.id == this LEI, and some legal-name string present.
GLEIF_LEI="254900OPPU84GM83MG36"
GLEIF_RESP=$(curl -s --max-time 15 \
  -H "Accept: application/vnd.api+json" \
  "https://api.gleif.org/api/v1/lei-records/$GLEIF_LEI")
echo "$GLEIF_RESP" | jq -e --arg lei "$GLEIF_LEI" '
  (.data.id == $lei)
  and (
    (.data.attributes.entity.legalName.name // .data.attributes.entity.legalName // "")
    | type == "string" and length > 0
  )
' >/dev/null || {
  echo "ERROR: GLEIF lookup for $GLEIF_LEI failed. Response:"
  echo "$GLEIF_RESP" | head -c 500
  echo
  exit 1
}
NAME=$(echo "$GLEIF_RESP" | jq -r '.data.attributes.entity.legalName.name // .data.attributes.entity.legalName // "?"')
echo "ok ($GLEIF_LEI → $NAME)"

# --- 3. sign a fresh payload --------------------------------------------------
step "3. POST /v1/sign"
STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)
PAYLOAD_JSON="{\"smoke\":true,\"run\":\"ci\",\"time\":\"$STAMP\"}"
PAYLOAD_B64=$(printf '%s' "$PAYLOAD_JSON" | base64 -w0 2>/dev/null || printf '%s' "$PAYLOAD_JSON" | base64 | tr -d '\n')

SIGN_BODY=$(jq -cn \
  --arg kid "$SMOKE_KEY_ID" \
  --arg pb  "$PAYLOAD_B64" \
  '{key_id:$kid, payload_b64:$pb, actor:"ci-smoke", policy:"smoke-v1"}')

SIGN_RESP=$(curl -sf --max-time 15 -X POST "$API/v1/sign" \
  -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
  -H "Content-Type: application/json" \
  -d "$SIGN_BODY")

SIG_B64=$(echo "$SIGN_RESP" | jq -r '.signature_b64 // empty')
EVENT_SEQ=$(echo "$SIGN_RESP" | jq -r '.event.seq // empty')
EVENT_HASH=$(echo "$SIGN_RESP" | jq -r '.event.hash_hex // empty')

[ -n "$SIG_B64" ] || { echo "ERROR: /v1/sign returned no signature_b64"; echo "$SIGN_RESP"; exit 1; }
[ -n "$EVENT_SEQ" ] || { echo "ERROR: /v1/sign returned no event.seq"; echo "$SIGN_RESP"; exit 1; }
echo "seq=$EVENT_SEQ hash=${EVENT_HASH:0:12}… sig=$(mask "$SIG_B64")"

# --- 4. verify the signature (should be VALID) -------------------------------
step "4. POST /v1/verify-signature — expect VALID"
VERIFY_BODY=$(jq -cn \
  --arg kid "$SMOKE_KEY_ID" \
  --arg pb  "$PAYLOAD_B64" \
  --arg sig "$SIG_B64" \
  '{key_id:$kid, payload_b64:$pb, signature_b64:$sig}')

VERIFY_RESP=$(curl -sf --max-time 10 -X POST "$API/v1/verify-signature" \
  -H "Content-Type: application/json" \
  -d "$VERIFY_BODY")

echo "$VERIFY_RESP" | jq -e '.valid == true' >/dev/null \
  || { echo "ERROR: valid signature reported as INVALID"; echo "$VERIFY_RESP"; exit 1; }
echo "ok"

# --- 5. verify a tampered payload (should be INVALID) ------------------------
step "5. POST /v1/verify-signature with flipped payload — expect INVALID"
TAMPERED_B64=$(printf '%s' "${PAYLOAD_JSON/smoke\":true/smoke\":false}" | base64 -w0 2>/dev/null \
  || printf '%s' "${PAYLOAD_JSON/smoke\":true/smoke\":false}" | base64 | tr -d '\n')

TAMPERED_BODY=$(jq -cn \
  --arg kid "$SMOKE_KEY_ID" \
  --arg pb  "$TAMPERED_B64" \
  --arg sig "$SIG_B64" \
  '{key_id:$kid, payload_b64:$pb, signature_b64:$sig}')

TAMPERED_RESP=$(curl -s --max-time 10 -X POST "$API/v1/verify-signature" \
  -H "Content-Type: application/json" \
  -d "$TAMPERED_BODY")

echo "$TAMPERED_RESP" | jq -e '.valid == false' >/dev/null \
  || { echo "ERROR: tampered signature reported as VALID — crypto broken"; echo "$TAMPERED_RESP"; exit 1; }
echo "ok"

# --- 6. walk the chain (should be INTACT) ------------------------------------
step "6. GET /v1/verify?tenant_id=… — expect INTACT"
CHAIN=$(curl -sf --max-time 15 \
  -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
  "$API/v1/verify?tenant_id=$SMOKE_TENANT_ID")

echo "$CHAIN" | jq -e '.ok == true' >/dev/null \
  || { echo "ERROR: chain reported TAMPERED on sentinel tenant"; echo "$CHAIN"; exit 1; }
LAST_SEQ=$(echo "$CHAIN" | jq -r '.last_seq // "?"')
echo "chain intact up to seq=$LAST_SEQ"

printf '\n✓ smoke passed\n'
