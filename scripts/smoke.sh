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

# ----------------------------------------------------------------------------
# HTTP helpers — captures status AND body on 4xx/5xx. Replaces the
# `curl -sf ... || true` pattern that would silently return an empty
# string when the server rejected a request, leaving later shell logic
# guessing at the failure (e.g. step 7's old "unexpected shape" error
# that actually meant "422 anchor not found").
#
# curl_or_die behaves semantically like `curl -sf`: pass the same args
# (minus `-sf`), it echos the body on success and `exit 1`s on non-2xx
# after printing the body to stderr. Drop-in replacement at every site
# where the old code hard-failed on HTTP errors anyway.
#
# curl_capture is the sibling for sites that WANT to inspect the status
# themselves (step 7's skip-on-feature-missing branch, for instance). It
# writes the body to the file whose path you pass as $1 and echoes the
# numeric status.
# ----------------------------------------------------------------------------
curl_or_die() {
  local tmp
  tmp=$(mktemp)
  local status
  status=$(curl -s -o "$tmp" -w '%{http_code}' "$@") || {
    echo "ERROR: curl transport failure on last request (no HTTP response)" >&2
    rm -f "$tmp"
    exit 1
  }
  if [ "$status" -lt 200 ] || [ "$status" -ge 300 ]; then
    echo >&2
    echo "ERROR: HTTP $status on last request" >&2
    head -c 800 "$tmp" >&2
    echo >&2
    rm -f "$tmp"
    exit 1
  fi
  cat "$tmp"
  rm -f "$tmp"
}

curl_capture() {
  local out_file="$1"
  shift
  curl -s -o "$out_file" -w '%{http_code}' "$@"
}
: "${SMOKE_KEY_ID:?SMOKE_KEY_ID must be set}"

API="${SMOKE_URL%/}"

# A note on logging: we deliberately DO NOT print SMOKE_WRITE_KEY or any response
# body that might carry secrets. Only status checks and short hashes.
mask() { printf '%s' "${1:0:4}…${1: -4}"; }

step() { printf '\n=== %s ===\n' "$1"; }

# --- 1. service health --------------------------------------------------------
step "1. /health"
HEALTH=$(curl_or_die --max-time 10 "$API/health")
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

SIGN_RESP=$(curl_or_die --max-time 15 -X POST "$API/v1/sign" \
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

VERIFY_RESP=$(curl_or_die --max-time 10 -X POST "$API/v1/verify-signature" \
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
CHAIN=$(curl_or_die --max-time 15 \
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
# MUST equal smoke-bootstrap.sh's LEI default; changing one without the
# other breaks this step silently with an unhelpful "unexpected shape"
# message. See the upfront assertion below.
SANDBOX_LEI="254900OPPU84GM83MG36"
SANDBOX_USER="ci-smoke-$(date -u +%s)"

# Self-documenting assertion: the sandbox provisioning endpoint requires
# a non-sandbox anchor tenant bound to SANDBOX_LEI. Without one, the API
# returns 422 and curl -sf swallows the body, leaving later code to guess
# at the failure. Look upfront and fail with an actionable message so the
# operator knows exactly what to run.
ANCHOR_HIT=$(curl_or_die --max-time 10 \
  -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
  "$API/v1/tenants" \
  | jq --arg lei "$SANDBOX_LEI" '[.[] | select(.lei == $lei)] | length')
if ! [ "${ANCHOR_HIT:-0}" -ge 1 ] 2>/dev/null; then
  echo "ERROR: step 7 needs an anchor tenant bound to LEI $SANDBOX_LEI."
  echo "       Re-run scripts/smoke-bootstrap.sh with SMOKE_SENTINEL_LEI=$SANDBOX_LEI,"
  echo "       or change SANDBOX_LEI in this script to an existing anchor's LEI."
  exit 1
fi

# Sandbox provision has two legitimate non-success states:
#   - 404 "no route" when the service was compiled without the `demo`
#     feature (pilot or core-only builds). Skip this step cleanly.
#   - anything else: hard fail with the status + body, matching the
#     task #10 observability pattern.
# curl_capture does the status + body split so we can branch on 404
# without the body-less "unexpected shape" ambiguity.
PROV_BODY_FILE=$(mktemp)
PROV_STATUS=$(curl_capture "$PROV_BODY_FILE" --max-time 15 -X POST "$API/v1/demo/sandbox/provision" \
  -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
  -H "X-Demo-User:  $SANDBOX_USER" \
  -H "Content-Type: application/json" \
  -d "$(jq -cn --arg lei "$SANDBOX_LEI" \
    '{scenarios: [{id:"ci", lei:$lei}]}')")
PROV=$(cat "$PROV_BODY_FILE")
rm -f "$PROV_BODY_FILE"

if [ "$PROV_STATUS" = "404" ]; then
  echo "skipped — service compiled without the \`demo\` feature (HTTP 404)"
elif [ "$PROV_STATUS" != "200" ] || ! echo "$PROV" | jq -e '.sandboxes | length == 1' >/dev/null 2>&1; then
  echo "ERROR: sandbox provision returned HTTP $PROV_STATUS"
  echo "$PROV" | head -c 800
  echo
  exit 1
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
  curl_or_die --max-time 15 -X POST "$API/v1/sign" \
    -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
    -H "Content-Type: application/json" \
    -d "$SBX_SIGN_BODY" >/dev/null \
    || { echo "ERROR: sign in sandbox failed"; exit 1; }

  BEFORE=$(curl_or_die --max-time 10 \
    -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
    "$API/v1/events?tenant_id=$SBX_TENANT&limit=500" \
    | jq 'length')
  [ "$BEFORE" -ge 1 ] || { echo "ERROR: expected ≥1 event after sign, got $BEFORE"; exit 1; }
  echo "  events after sign: $BEFORE"

  # Reset wipes just OUR events (not public anchors, not other sandboxes).
  RESET=$(curl_or_die --max-time 10 -X POST "$API/v1/demo/sandbox/reset" \
    -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
    -H "X-Demo-User:  $SANDBOX_USER")
  CLEARED=$(echo "$RESET" | jq -r '.cleared_events')
  echo "  reset cleared $CLEARED events"

  AFTER=$(curl_or_die --max-time 10 \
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
CA_BODY=$(curl_or_die --max-time 10 -D "$CA_HEADERS" "$API/.well-known/raetia-ca-root.pem")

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

KEY_ROW=$(curl_or_die --max-time 10 "$API/v1/keys/$SMOKE_KEY_ID")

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
VERIFY_RESP=$(curl_or_die --max-time 10 -X POST "$API/v1/verify-cert-chain" \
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

# --- 12. NGSI-LD envelope (Track N·N1) --------------------------------------
# Verifies the new format=ngsi-ld path on /v1/sign returns a signed_entity
# with a raetiaSignature Property, and that /ngsi-ld/context/v1 is served as
# application/ld+json.
step "12. POST /v1/sign format=ngsi-ld + GET /ngsi-ld/context/v1"
NGSI_BODY=$(jq -cn --arg kid "$SMOKE_KEY_ID" \
  '{key_id:$kid,
    format:"ngsi-ld",
    payload_json:{id:"urn:ngsi-ld:Invoice:SMOKE-1", type:"Invoice", amount:42},
    actor:"ci-smoke", policy:"smoke-v1"}')
NGSI_RESP=$(curl_or_die --max-time 15 -X POST "$API/v1/sign" \
  -H "Content-Type: application/json" \
  -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
  -d "$NGSI_BODY")
echo "$NGSI_RESP" | jq -e '.signed_entity.raetiaSignature.type=="Property"' >/dev/null \
  || { echo "ERROR: NGSI-LD envelope missing raetiaSignature Property"; echo "$NGSI_RESP"; exit 1; }
echo "$NGSI_RESP" | jq -e '.signed_entity["@context"] | type=="array"' >/dev/null \
  || { echo "ERROR: NGSI-LD envelope missing @context array"; echo "$NGSI_RESP"; exit 1; }

CTX_CT=$(curl -s -o /tmp/ngsi-ctx -w '%{content_type}' --max-time 10 "$API/ngsi-ld/context/v1")
case "$CTX_CT" in
  application/ld+json*) : ;;
  *) echo "ERROR: /ngsi-ld/context/v1 served as '$CTX_CT' (want application/ld+json)"; head -c 400 /tmp/ngsi-ctx; exit 1 ;;
esac
jq -e '."@context".raetiaSignature' /tmp/ngsi-ctx >/dev/null \
  || { echo "ERROR: @context missing raetiaSignature term"; head -c 400 /tmp/ngsi-ctx; exit 1; }
rm -f /tmp/ngsi-ctx
echo "ok"

# --- 13. NGSI-LD scenario contexts + verify-signature payload_json (N·N2a) ---
# Four extension @context docs (one per demo scenario) + a round-trip
# sign+verify using payload_json on both ends to prove the JCS path works
# end-to-end. An unknown model must 404 so a typo at a caller fails hard.
step "13. NGSI-LD scenario contexts + verify-signature payload_json round-trip"
for model in invoice shipment batch-release reinsurance-settlement; do
  CT=$(curl -s -o /tmp/ngsi-sctx -w '%{content_type}' --max-time 10 "$API/ngsi-ld/context/$model/v1")
  case "$CT" in
    application/ld+json*) : ;;
    *) echo "ERROR: /ngsi-ld/context/$model/v1 served as '$CT'"; head -c 400 /tmp/ngsi-sctx; exit 1 ;;
  esac
  jq -e '."@context".raetia | startswith("https://raetia.swiss/ns/")' /tmp/ngsi-sctx >/dev/null \
    || { echo "ERROR: $model context missing raetia namespace prefix"; head -c 400 /tmp/ngsi-sctx; exit 1; }
  # SDM discipline: schema.org namespace must be declared on every
  # extension context so downstream JSON-LD consumers resolve the
  # borrowed schema.org terms.
  jq -e '."@context".schema == "https://schema.org/"' /tmp/ngsi-sctx >/dev/null \
    || { echo "ERROR: $model context missing schema.org namespace"; head -c 400 /tmp/ngsi-sctx; exit 1; }
done
# Invoice + Shipment must map their entity type to the schema.org term
# rather than mint a raetia:* one. Guards against drift away from the
# SDM-first discipline documented in docs/ngsi-ld.md §7.
curl -s --max-time 10 "$API/ngsi-ld/context/invoice/v1" > /tmp/ngsi-inv
jq -e '."@context".Invoice == "schema:Invoice"' /tmp/ngsi-inv >/dev/null \
  || { echo "ERROR: invoice context no longer maps Invoice → schema:Invoice"; cat /tmp/ngsi-inv; exit 1; }
curl -s --max-time 10 "$API/ngsi-ld/context/shipment/v1" > /tmp/ngsi-shp
jq -e '."@context".Shipment == "schema:ParcelDelivery"' /tmp/ngsi-shp >/dev/null \
  || { echo "ERROR: shipment context no longer maps Shipment → schema:ParcelDelivery"; cat /tmp/ngsi-shp; exit 1; }
rm -f /tmp/ngsi-inv /tmp/ngsi-shp
# Unknown model → 404
UNK_STATUS=$(curl -s -o /tmp/ngsi-sctx -w '%{http_code}' --max-time 10 "$API/ngsi-ld/context/nope/v1")
[ "$UNK_STATUS" = "404" ] \
  || { echo "ERROR: unknown scenario context returned $UNK_STATUS, want 404"; head -c 400 /tmp/ngsi-sctx; exit 1; }

# Round-trip: sign JSON with format=ngsi-ld, verify with payload_json
RT_BODY=$(jq -cn --arg kid "$SMOKE_KEY_ID" \
  '{key_id:$kid,
    format:"ngsi-ld",
    payload_json:{id:"urn:ngsi-ld:Invoice:ROUNDTRIP-1", type:"Invoice", amount:{"type":"Property","value":777}},
    contexts:["https://api.raetia.swiss/ngsi-ld/context/invoice/v1"],
    actor:"ci-smoke", policy:"smoke-v1"}')
RT_SIGN=$(curl_or_die --max-time 15 -X POST "$API/v1/sign" \
  -H "Content-Type: application/json" \
  -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
  -d "$RT_BODY")
RT_SIG=$(echo "$RT_SIGN" | jq -r '.signature_b64 // empty')
[ -n "$RT_SIG" ] || { echo "ERROR: /v1/sign ngsi-ld round-trip returned no signature"; echo "$RT_SIGN"; exit 1; }

# Positive verify via payload_json
VP_BODY=$(jq -cn --arg kid "$SMOKE_KEY_ID" --arg sig "$RT_SIG" \
  '{key_id:$kid,
    payload_json:{id:"urn:ngsi-ld:Invoice:ROUNDTRIP-1", type:"Invoice", amount:{"type":"Property","value":777}},
    signature_b64:$sig}')
VP_RESP=$(curl_or_die --max-time 10 -X POST "$API/v1/verify-signature" \
  -H "Content-Type: application/json" \
  -d "$VP_BODY")
echo "$VP_RESP" | jq -e '.valid == true' >/dev/null \
  || { echo "ERROR: payload_json round-trip verify returned INVALID"; echo "$VP_RESP"; exit 1; }

# Negative verify via tampered payload_json
VT_BODY=$(jq -cn --arg kid "$SMOKE_KEY_ID" --arg sig "$RT_SIG" \
  '{key_id:$kid,
    payload_json:{id:"urn:ngsi-ld:Invoice:ROUNDTRIP-1", type:"Invoice", amount:{"type":"Property","value":999}},
    signature_b64:$sig}')
VT_RESP=$(curl -s --max-time 10 -X POST "$API/v1/verify-signature" \
  -H "Content-Type: application/json" \
  -d "$VT_BODY")
echo "$VT_RESP" | jq -e '.valid == false' >/dev/null \
  || { echo "ERROR: tampered payload_json reported VALID — JCS canonicalisation broken"; echo "$VT_RESP"; exit 1; }

# 400 case: payload_b64 and payload_json together on verify
AMB_STATUS=$(curl -s -o /tmp/ngsi-sctx -w '%{http_code}' --max-time 10 -X POST "$API/v1/verify-signature" \
  -H "Content-Type: application/json" \
  -d "$(jq -cn --arg kid "$SMOKE_KEY_ID" --arg sig "$RT_SIG" \
    '{key_id:$kid, payload_b64:"YQ==", payload_json:{a:1}, signature_b64:$sig}')")
[ "$AMB_STATUS" = "400" ] \
  || { echo "ERROR: ambiguous payload returned $AMB_STATUS, want 400"; head -c 400 /tmp/ngsi-sctx; exit 1; }
rm -f /tmp/ngsi-sctx
echo "ok"

# --- 14. Broker publish round-trip (Track N·N3) ------------------------------
# Signed-entity round-trip through the public Coraine broker. Proves:
#   * the broker is reachable and serving NGSI-LD conformantly;
#   * our signed_entity shape POSTs cleanly to a vanilla NGSI-LD broker
#     — nothing proprietary in the body, no translation step;
#   * raetiaSignature survives the round-trip byte-for-byte;
#   * independent re-verify works from the fetched entity without any
#     Raetia-side state.
#
# SMOKE_BROKER_URL is optional — defaults to https://broker.raetia.swiss,
# so CI only has to set it when pointing at a staging broker. The step
# skips if the broker is unreachable (not every smoke run wants a broker
# dependency; the hard assertion is on main-only CI).
: "${SMOKE_BROKER_URL:=https://broker.raetia.swiss}"
if curl -sf --max-time 5 "$SMOKE_BROKER_URL/ngsi-ld/ex/v1/version" >/dev/null 2>&1 \
  || curl -sf --max-time 5 "$SMOKE_BROKER_URL/ngsi-ld/v1/entities?limit=1" >/dev/null 2>&1; then

  step "14. broker publish — sign → POST broker → GET broker → re-verify"
  BR_SIGN_BODY=$(jq -cn --arg kid "$SMOKE_KEY_ID" \
    '{key_id:$kid,
      format:"ngsi-ld",
      payload_json:{id:"urn:ngsi-ld:Invoice:SMOKE-BROKER-14", type:"Invoice", amount:{"type":"Property","value":42}},
      contexts:["https://api.raetia.swiss/ngsi-ld/context/invoice/v1"],
      actor:"ci-smoke", policy:"smoke-v1"}')
  BR_SIGN=$(curl_or_die --max-time 15 -X POST "$API/v1/sign" \
    -H "Content-Type: application/json" \
    -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
    -d "$BR_SIGN_BODY")
  BR_SIG=$(echo "$BR_SIGN" | jq -r '.signature_b64 // empty')
  BR_ENT=$(echo "$BR_SIGN" | jq -c '.signed_entity')
  [ -n "$BR_SIG" ] && [ "$BR_ENT" != "null" ] \
    || { echo "ERROR: broker round-trip sign returned no signed_entity"; echo "$BR_SIGN"; exit 1; }
  BR_ID=$(echo "$BR_ENT" | jq -r '.id')

  # POST to broker — standard NGSI-LD. Caddy's auth header for the
  # public broker is set via SMOKE_BROKER_WRITE_KEY (optional; the
  # broker also accepts localhost-network writes without it).
  BR_POST_HDRS=(-H "Content-Type: application/ld+json")
  [ -n "${SMOKE_BROKER_WRITE_KEY:-}" ] && BR_POST_HDRS+=(-H "X-Raetia-Broker-Key: $SMOKE_BROKER_WRITE_KEY")
  BR_POST_STATUS=$(curl -s -o /tmp/br-post -w '%{http_code}' --max-time 10 \
    -X POST "$SMOKE_BROKER_URL/ngsi-ld/v1/entities" \
    "${BR_POST_HDRS[@]}" \
    -d "$BR_ENT")
  # 201 Created on first run, 409 Conflict if the smoke's entity id
  # already exists (previous run). On 409, PATCH the attributes.
  case "$BR_POST_STATUS" in
    201|204) : ;;
    409)
      # Idempotent — just overwrite the attributes.
      BR_ATTRS=$(echo "$BR_ENT" | jq 'del(.id, .type)')
      BR_PATCH_STATUS=$(curl -s -o /tmp/br-post -w '%{http_code}' --max-time 10 \
        -X PATCH "$SMOKE_BROKER_URL/ngsi-ld/v1/entities/$BR_ID/attrs" \
        "${BR_POST_HDRS[@]}" \
        -d "$BR_ATTRS")
      [ "$BR_PATCH_STATUS" = "204" ] \
        || { echo "ERROR: broker PATCH returned $BR_PATCH_STATUS. body:"; head -c 400 /tmp/br-post; exit 1; }
      ;;
    *) echo "ERROR: broker POST returned $BR_POST_STATUS. body:"; head -c 400 /tmp/br-post; exit 1 ;;
  esac
  rm -f /tmp/br-post

  # GET it back — the public read path; no auth.
  BR_GET=$(curl -sf --max-time 10 "$SMOKE_BROKER_URL/ngsi-ld/v1/entities/$BR_ID" -H "Accept: application/ld+json")
  echo "$BR_GET" | jq -e '.type == "Invoice"' >/dev/null \
    || { echo "ERROR: fetched entity has wrong type"; echo "$BR_GET" | head -c 400; exit 1; }
  echo "$BR_GET" | jq -e '.raetiaSignature.type == "Property"' >/dev/null \
    || { echo "ERROR: fetched entity missing raetiaSignature Property"; echo "$BR_GET" | head -c 400; exit 1; }
  BR_SIG_ROUND=$(echo "$BR_GET" | jq -r '.raetiaSignature.value.signatureB64')
  [ "$BR_SIG_ROUND" = "$BR_SIG" ] \
    || { echo "ERROR: raetiaSignature did not round-trip byte-for-byte through the broker"; exit 1; }

  # Independent re-verify — hit /v1/verify-signature with the fetched
  # entity minus @context and raetiaSignature, matching what the server
  # originally JCS-signed.
  BR_INPUT=$(echo "$BR_GET" | jq 'del(."@context", .raetiaSignature)')
  BR_VERIFY=$(curl_or_die --max-time 10 -X POST "$API/v1/verify-signature" \
    -H "Content-Type: application/json" \
    -d "$(jq -cn --arg kid "$SMOKE_KEY_ID" --arg sig "$BR_SIG" --argjson p "$BR_INPUT" \
      '{key_id:$kid, payload_json:$p, signature_b64:$sig}')")
  echo "$BR_VERIFY" | jq -e '.valid == true' >/dev/null \
    || { echo "ERROR: re-verify of broker-fetched entity returned INVALID"; echo "$BR_VERIFY"; exit 1; }
  echo "ok (published $BR_ID, round-trip + re-verify intact)"
else
  echo "=== 14. broker publish ==="
  echo "skipped — $SMOKE_BROKER_URL unreachable (set SMOKE_BROKER_URL or ship broker first)"
fi

# --- 15. OpenAPI spec + Swagger UI (Phase C·P1) -----------------------
step "15. OpenAPI spec + Swagger UI served"
OPENAPI_STATUS=$(curl -s -o /tmp/openapi.json -w '%{http_code}' --max-time 10 "$API/openapi.json")
if [ "$OPENAPI_STATUS" != "200" ]; then
  echo "ERROR: GET /openapi.json returned $OPENAPI_STATUS (want 200)"
  head -c 200 /tmp/openapi.json; echo
  exit 1
fi
# The spec must be valid JSON and must include every public route. As of
# 2026-12-31 all nine are annotated — regress-detection: adding a new
# public route without an annotation makes this step fail loudly.
jq -e '.openapi | startswith("3.")' /tmp/openapi.json >/dev/null \
  || { echo "ERROR: /openapi.json is not an OpenAPI 3.x document"; head -c 400 /tmp/openapi.json; exit 1; }
for path_check in \
  '.paths["/health"].get' \
  '.paths["/v1/tenants"].post' \
  '.paths["/v1/tenants"].get' \
  '.paths["/v1/keys"].post' \
  '.paths["/v1/keys"].get' \
  '.paths["/v1/keys/{key_id}"].get' \
  '.paths["/v1/sign"].post' \
  '.paths["/v1/events"].get' \
  '.paths["/v1/verify"].get' \
  '.paths["/v1/verify-signature"].post' \
  '.paths["/v1/verify-cert-chain"].post' \
  '.paths["/.well-known/raetia-ca-root.pem"].get' \
  ; do
  jq -e "$path_check" /tmp/openapi.json >/dev/null \
    || { echo "ERROR: /openapi.json missing $path_check"; exit 1; }
done
echo "ok — OpenAPI 3.x document served with all 12 public endpoint operations"

DOCS_STATUS=$(curl -s -o /tmp/docs.html -w '%{http_code}' --max-time 10 "$API/docs")
if [ "$DOCS_STATUS" != "200" ]; then
  echo "ERROR: GET /docs returned $DOCS_STATUS (want 200)"
  head -c 200 /tmp/docs.html; echo
  exit 1
fi
grep -q "swagger-ui" /tmp/docs.html \
  || { echo "ERROR: /docs body does not look like Swagger UI (no 'swagger-ui' token found)"; exit 1; }
echo "ok — Swagger UI reachable at $API/docs"
rm -f /tmp/openapi.json /tmp/docs.html

printf '\n✓ smoke passed\n'
