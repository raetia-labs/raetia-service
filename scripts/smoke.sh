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

# --- 7. sandbox provision + reset -------------------------------------------
# Covers the demo-site backing endpoints. We pretend to be a basic-auth user
# via X-Demo-User (normally injected by Caddy). Provision creates a sandbox
# for us, we sign in it, reset wipes just our events.
step "7. sandbox: provision → sign → reset → events=0"
# Use the sentinel LEI so the anchor exists and provision can mirror it.
# GLEIF Foundation's own LEI — the one the sentinel is already bound to.
SANDBOX_LEI="254900OPPU84GM83MG36"
SANDBOX_USER="ci-smoke-$(date -u +%s)"

PROV=$(curl -sf --max-time 15 -X POST "$API/v1/demo/sandbox/provision" \
  -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
  -H "X-Demo-User:  $SANDBOX_USER" \
  -H "Content-Type: application/json" \
  -d "$(jq -cn --arg lei "$SANDBOX_LEI" \
    '{scenarios: [{id:"ci", lei:$lei}]}')" || true)

if ! echo "$PROV" | jq -e '.sandboxes | length == 1' >/dev/null 2>&1; then
  # Non-fatal if the deployed service doesn't have the demo feature compiled in
  # (pilot / core-only builds). Skip step 7 cleanly in that case.
  if echo "$PROV" | jq -e '.error' >/dev/null 2>&1; then
    MSG=$(echo "$PROV" | jq -r '.error')
    if [[ "$MSG" == *"not found"* || "$MSG" == *"No route"* ]]; then
      echo "skipped — service compiled without the \`demo\` feature"
    else
      echo "ERROR: sandbox provision failed: $MSG"; echo "$PROV"; exit 1
    fi
  else
    echo "ERROR: sandbox provision returned unexpected shape"; echo "$PROV"; exit 1
  fi
else
  SBX_TENANT=$(echo "$PROV" | jq -r '.sandboxes[0].tenant_id')
  SBX_KEY=$(echo "$PROV" | jq -r '.sandboxes[0].key_id')
  echo "  provisioned sandbox tenant=$SBX_TENANT key=$(mask "$SBX_KEY")"

  # Sign in the sandbox so the chain actually grows.
  SBX_PAYLOAD=$(printf '%s' '{"sandbox_smoke":true}' | base64 -w0 2>/dev/null \
    || printf '%s' '{"sandbox_smoke":true}' | base64 | tr -d '\n')
  SBX_SIGN_BODY=$(jq -cn \
    --arg k "$SBX_KEY" --arg p "$SBX_PAYLOAD" \
    '{key_id:$k, payload_b64:$p, actor:"ci-sandbox-smoke", policy:"smoke-v1"}')
  curl -sf --max-time 15 -X POST "$API/v1/sign" \
    -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
    -H "Content-Type: application/json" \
    -d "$SBX_SIGN_BODY" >/dev/null \
    || { echo "ERROR: sign in sandbox failed"; exit 1; }

  BEFORE=$(curl -sf --max-time 10 \
    -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
    "$API/v1/events?tenant_id=$SBX_TENANT&limit=500" \
    | jq 'length')
  [ "$BEFORE" -ge 1 ] || { echo "ERROR: expected ≥1 event after sign, got $BEFORE"; exit 1; }
  echo "  events after sign: $BEFORE"

  # Reset wipes just OUR events (not public anchors, not other sandboxes).
  RESET=$(curl -sf --max-time 10 -X POST "$API/v1/demo/sandbox/reset" \
    -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
    -H "X-Demo-User:  $SANDBOX_USER")
  CLEARED=$(echo "$RESET" | jq -r '.cleared_events')
  echo "  reset cleared $CLEARED events"

  AFTER=$(curl -sf --max-time 10 \
    -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
    "$API/v1/events?tenant_id=$SBX_TENANT&limit=500" \
    | jq 'length')
  [ "$AFTER" -eq 0 ] || { echo "ERROR: expected 0 events after reset, got $AFTER"; exit 1; }
  echo "  events after reset: 0 ✓"
fi

# --- 8. OpenCorporates lookup -----------------------------------------------
# Only runs if the service is actually configured with an OC key. Novartis
# at ch/372098 is known-good.
step "8. POST /v1/tenants via OpenCorporates (ch/372098 → Novartis)"
OC_DISPLAY="ci-smoke-oc-$(date -u +%s)"
OC_RESP=$(curl -s --max-time 15 -X POST "$API/v1/tenants" \
  -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
  -H "Content-Type: application/json" \
  -d "$(jq -cn --arg d "$OC_DISPLAY" \
    '{display:$d, company_ref:{jurisdiction:"ch", company_number:"372098"}}')")

if echo "$OC_RESP" | jq -e '.opencorporates.name' >/dev/null 2>&1; then
  OC_NAME=$(echo "$OC_RESP" | jq -r '.opencorporates.name')
  OC_TENANT=$(echo "$OC_RESP" | jq -r '.tenant_id')
  echo "  OC bound: $OC_NAME (tenant=$OC_TENANT)"
  # Clean up the test tenant via DELETE is not exposed yet, so leave it;
  # Phase B·O DELETE /v1/tenant lands later. The display prefix 'ci-smoke-oc-'
  # makes these easy to grep + bulk-delete via psql if they accumulate.
elif echo "$OC_RESP" | jq -e '.error' >/dev/null 2>&1; then
  OC_ERR=$(echo "$OC_RESP" | jq -r '.error')
  if [[ "$OC_ERR" == *"already exists"* ]]; then
    # A prior run left a tenant for this LEI → the OC path already proven;
    # a DELETE /v1/tenant endpoint lands in Phase B·O so we can clean up.
    echo "  OC path previously proven — tenant for ch/372098 already exists"
  elif [[ "$OC_ERR" == *"api_token"* || "$OC_ERR" == *"OpenCorporates"* || "$OC_ERR" == *"not found"* ]]; then
    echo "skipped — OpenCorporates not usable: $OC_ERR"
  else
    echo "ERROR: unexpected tenant creation error: $OC_ERR"
    exit 1
  fi
else
  echo "ERROR: /v1/tenants returned unexpected shape"
  echo "$OC_RESP"
  exit 1
fi

# --- 9. trust anchor discovery ----------------------------------------------
# GET /.well-known/raetia-ca-root.pem — the URL tenant certs' AIA/CDP point
# at. Must be public, PEM-shaped, and carry the fingerprint header so
# verifiers can short-circuit pinning without re-hashing. The expected
# fingerprint lives in SMOKE_CA_FINGERPRINT if set — skipped when unset so
# the check is still meaningful on a PR deploy without that secret wired.
step "9. GET /.well-known/raetia-ca-root.pem"
CA_HEADERS=$(mktemp)
CA_BODY=$(curl -sf --max-time 10 -D "$CA_HEADERS" "$API/.well-known/raetia-ca-root.pem")

if ! echo "$CA_BODY" | head -n1 | grep -q '^-----BEGIN CERTIFICATE-----$'; then
  echo "ERROR: CA endpoint did not return PEM"
  echo "$CA_BODY" | head -c 400
  rm -f "$CA_HEADERS"
  exit 1
fi
if ! echo "$CA_BODY" | tail -n1 | grep -q 'END CERTIFICATE'; then
  echo "ERROR: CA PEM body truncated (no END marker)"
  rm -f "$CA_HEADERS"
  exit 1
fi

CTYPE=$(awk 'tolower($1) == "content-type:" {sub(/\r$/,""); print $2}' "$CA_HEADERS" | head -n1)
[ "$CTYPE" = "application/x-pem-file" ] \
  || { echo "ERROR: Content-Type is '$CTYPE', expected application/x-pem-file"; rm -f "$CA_HEADERS"; exit 1; }

CACHE=$(awk 'tolower($1) == "cache-control:" {sub(/\r$/,""); sub(/^[^ ]+ +/,""); print}' "$CA_HEADERS" | head -n1)
echo "$CACHE" | grep -qi 'public' \
  || { echo "ERROR: Cache-Control is '$CACHE', expected public, max-age=..."; rm -f "$CA_HEADERS"; exit 1; }

FP=$(awk 'tolower($1) == "x-raetia-ca-fingerprint-sha256:" {sub(/\r$/,""); sub(/^[^ ]+ +/,""); print}' "$CA_HEADERS" | head -n1)
[ -n "$FP" ] \
  || { echo "ERROR: X-Raetia-CA-Fingerprint-SHA256 header missing"; rm -f "$CA_HEADERS"; exit 1; }
echo "  fingerprint = $FP"

# Cross-check: the served PEM must hash to the header's fingerprint.
# Keeps us honest about any future refactor.
LOCAL_FP=$(printf '%s' "$CA_BODY" | openssl x509 -noout -fingerprint -sha256 2>/dev/null \
  | awk -F= '{print $2}' | tr -d '\r')
[ "$LOCAL_FP" = "$FP" ] \
  || { echo "ERROR: served PEM hashes to '$LOCAL_FP' but header says '$FP'"; rm -f "$CA_HEADERS"; exit 1; }

# Optional pinning check — if the operator set SMOKE_CA_FINGERPRINT, the
# served fingerprint must match it, otherwise the CA has silently rotated.
if [ -n "${SMOKE_CA_FINGERPRINT:-}" ]; then
  [ "$FP" = "$SMOKE_CA_FINGERPRINT" ] \
    || { echo "ERROR: CA rotated — expected $SMOKE_CA_FINGERPRINT got $FP"; rm -f "$CA_HEADERS"; exit 1; }
  echo "  pin check: matches SMOKE_CA_FINGERPRINT ✓"
fi
rm -f "$CA_HEADERS"
echo "ok"

# --- 10. tenant cert chain verification -------------------------------------
# Three sub-checks make this step a full regression gate for
# Phase B·E1a Stages 2C, 3B and 4:
#   a) the sentinel key response carries both cert_pem and parsed cert_info
#   b) that leaf verifies as valid via POST /v1/verify-cert-chain, with the
#      reported CA fingerprint matching what /.well-known served in step 9
#   c) a disposable foreign Ed25519 self-signed cert is rejected
# A break in any of (a)(b)(c) means something regressed between issuance
# and verification, which the end-user demo would show as a red chain.
step "10. tenant cert chain verification"

KEY_ROW=$(curl -sf --max-time 10 "$API/v1/keys/$SMOKE_KEY_ID")

# (a) cert_pem + cert_info present.
CERT_PEM=$(echo "$KEY_ROW" | jq -r '.cert_pem // empty')
LEAF_FP=$(echo "$KEY_ROW" | jq -r '.cert_info.fingerprint_sha256 // empty')
LEAF_ISSUER=$(echo "$KEY_ROW" | jq -r '.cert_info.issuer // empty')
LEAF_SUBJECT=$(echo "$KEY_ROW" | jq -r '.cert_info.subject // empty')
if [ -z "$CERT_PEM" ] || [ -z "$LEAF_FP" ]; then
  echo "ERROR: GET /v1/keys/$SMOKE_KEY_ID has no cert_pem or cert_info"
  echo "$KEY_ROW" | head -c 500
  exit 1
fi
echo "  leaf subject = $LEAF_SUBJECT"
echo "  leaf issuer  = $LEAF_ISSUER"
echo "  leaf fp      = ${LEAF_FP:0:23}…"

# (b) chain verifies as VALID. The CA fingerprint reported by the
# verify endpoint must equal the fingerprint served by step 9's
# /.well-known — otherwise one side has stale bytes.
VERIFY_BODY=$(jq -cn --arg pem "$CERT_PEM" '{cert_pem: $pem}')
VERIFY_RESP=$(curl -sf --max-time 10 -X POST "$API/v1/verify-cert-chain" \
  -H "Content-Type: application/json" \
  -d "$VERIFY_BODY")
echo "$VERIFY_RESP" | jq -e '.valid == true' >/dev/null \
  || { echo "ERROR: legitimate sentinel leaf reported as INVALID"; echo "$VERIFY_RESP"; exit 1; }
CA_FP_FROM_VERIFY=$(echo "$VERIFY_RESP" | jq -r '.ca.fingerprint_sha256 // empty')
[ "$CA_FP_FROM_VERIFY" = "$FP" ] \
  || { echo "ERROR: CA fingerprint drift — /.well-known=$FP, verify.ca=$CA_FP_FROM_VERIFY"; exit 1; }
echo "  chain = VALID, CA fp matches /.well-known ✓"

# (c) a foreign Ed25519 self-signed cert must come back INVALID.
# Generated on the fly so we don't ship a key around in repo secrets.
FOREIGN_DIR=$(mktemp -d)
openssl genpkey -algorithm ed25519 -out "$FOREIGN_DIR/k.pem" 2>/dev/null
openssl req -x509 -new -key "$FOREIGN_DIR/k.pem" -out "$FOREIGN_DIR/c.pem" -days 1 \
  -subj "/C=CH/O=ci-foreign/CN=raetia-ci-foreign" 2>/dev/null
FOREIGN_PEM=$(cat "$FOREIGN_DIR/c.pem")
rm -rf "$FOREIGN_DIR"

FOREIGN_BODY=$(jq -cn --arg pem "$FOREIGN_PEM" '{cert_pem: $pem}')
FOREIGN_RESP=$(curl -s --max-time 10 -X POST "$API/v1/verify-cert-chain" \
  -H "Content-Type: application/json" \
  -d "$FOREIGN_BODY")
echo "$FOREIGN_RESP" | jq -e '.valid == false' >/dev/null \
  || { echo "ERROR: foreign self-signed cert reported as VALID — chain check broken"; echo "$FOREIGN_RESP"; exit 1; }
FOREIGN_REASON=$(echo "$FOREIGN_RESP" | jq -r '.reason // "no reason"')
echo "  foreign cert correctly rejected: ${FOREIGN_REASON:0:70}"

echo "ok"

# --- 11. verify-cert-chain input hygiene ------------------------------------
# Garbage-in → 400 with a structured error. Keeps us honest about the
# parse path, which otherwise looks the same as a chain failure to a
# distracted operator.
step "11. POST /v1/verify-cert-chain with unparseable PEM — expect 400"
BAD_STATUS=$(curl -s -o /tmp/vcc-bad -w '%{http_code}' --max-time 10 -X POST "$API/v1/verify-cert-chain" \
  -H "Content-Type: application/json" \
  -d '{"cert_pem":"-----BEGIN CERTIFICATE-----\nthis is not a cert\n-----END CERTIFICATE-----\n"}')
[ "$BAD_STATUS" = "400" ] \
  || { echo "ERROR: expected 400 on bogus PEM, got $BAD_STATUS. Body:"; head -c 400 /tmp/vcc-bad; echo; exit 1; }
jq -e '.error' /tmp/vcc-bad >/dev/null \
  || { echo "ERROR: 400 response did not carry an {error: ...} body"; head -c 400 /tmp/vcc-bad; exit 1; }
rm -f /tmp/vcc-bad
echo "ok"

printf '\n✓ smoke passed\n'
