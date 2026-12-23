#!/usr/bin/env bash
#
# Demo smoke tier-A — HTTP-level checks of demo.raetia.swiss.
#
# Catches regressions that the api.raetia.swiss smoke misses entirely:
#   * Caddy site-block breakage (basic_auth, CSP, security headers)
#   * /demo-api reverse-proxy misconfig (header_up X-Raetia-Key dropped)
#   * Let's Encrypt renewal failure on demo.raetia.swiss
#   * Dead demo HTML (file mount wrong in the caddy container)
#
# Required env:
#   DEMO_URL                — https://demo.raetia.swiss
#   DEMO_BASIC_AUTH_USER    — CI-dedicated basic auth user (NOT chandra)
#   DEMO_BASIC_AUTH_PASS    — password for the above user
#
# Idempotent — the sandbox-provision step is already idempotent on the
# service side (one sandbox per {user, scenario_lei}).

set -euo pipefail

: "${DEMO_URL:?DEMO_URL must be set}"
: "${DEMO_BASIC_AUTH_USER:?DEMO_BASIC_AUTH_USER must be set}"
: "${DEMO_BASIC_AUTH_PASS:?DEMO_BASIC_AUTH_PASS must be set}"

ORIGIN="${DEMO_URL%/}"
AUTH="$DEMO_BASIC_AUTH_USER:$DEMO_BASIC_AUTH_PASS"

step() { printf '\n=== %s ===\n' "$1"; }

# --- 1. basic-auth gate stays in place --------------------------------------
step "1. GET / without credentials — expect 401"
NOAUTH_STATUS=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$ORIGIN/")
if [ "$NOAUTH_STATUS" != "401" ]; then
  echo "ERROR: expected 401 without credentials, got $NOAUTH_STATUS"
  echo "       (if this is 200, basic_auth is OFF — security regression)"
  exit 1
fi
echo "✓ 401 without credentials"

# --- 2. auth'd GET returns the demo page + hardened headers -----------------
step "2. GET / with credentials — expect 200 + CSP + noindex + HSTS"
HEADERS=$(curl -sfI --max-time 10 -u "$AUTH" "$ORIGIN/" || true)
if [ -z "$HEADERS" ]; then
  echo "ERROR: authenticated GET / failed entirely"
  exit 1
fi

# Headers that MUST be present
need_header() {
  local h="$1"
  local wants="$2"
  if ! echo "$HEADERS" | grep -qi "^${h}: ${wants}"; then
    echo "ERROR: missing or wrong '$h' header. Expected prefix '$wants'. Full headers:"
    echo "$HEADERS"
    exit 1
  fi
  echo "  ✓ $h present"
}

# content-security-policy must allow inline scripts + styles for this
# single-file HTML; this is the exact header that silently broke the demo
# before.
need_header "content-security-policy" "default-src 'self'"

# X-Robots-Tag: noindex, nofollow, noarchive, nosnippet
need_header "x-robots-tag" "noindex"

# HSTS
need_header "strict-transport-security" "max-age"

# X-Frame-Options
need_header "x-frame-options" "DENY"

echo "✓ security headers intact"

# --- 3. /demo-api proxies to api.raetia.swiss with X-Raetia-Key injected ---
step "3. GET /demo-api/health — expect 200 proxied from api.raetia.swiss"
HEALTH=$(curl -sf --max-time 10 -u "$AUTH" "$ORIGIN/demo-api/health")
echo "$HEALTH" | jq -e '(.status == "healthy" or .status == "ok" or .ok == true)' >/dev/null \
  || { echo "ERROR: /demo-api/health didn't return a healthy shape"; echo "$HEALTH"; exit 1; }
echo "✓ /demo-api proxies correctly (and is injecting X-Raetia-Key — otherwise we'd get 401 from upstream)"

# --- 4. Sandbox provision round-trip through the Caddy proxy ---------------
# This is the end-to-end check: it needs Caddy to inject BOTH
# X-Raetia-Key (service write key) AND X-Demo-User (basic auth principal)
# correctly. If either is missing, the service rejects the request.
step "4. POST /demo-api/v1/demo/sandbox/provision — expect a sandbox back"
PROV=$(curl -sf --max-time 15 -u "$AUTH" \
  -X POST "$ORIGIN/demo-api/v1/demo/sandbox/provision" \
  -H "Content-Type: application/json" \
  -d '{"scenarios":[{"id":"demo-smoke","lei":"254900OPPU84GM83MG36"}]}')

echo "$PROV" | jq -e '.sandboxes | length == 1' >/dev/null \
  || { echo "ERROR: sandbox provision didn't return a sandbox"; echo "$PROV"; exit 1; }
SBX_USER=$(echo "$PROV" | jq -r '.user')
SBX_TENANT=$(echo "$PROV" | jq -r '.sandboxes[0].tenant_id')
echo "✓ sandbox provisioned for user=$SBX_USER tenant=$SBX_TENANT"

# Verify X-Demo-User was actually forwarded (not spoofed, not dropped):
# the returned .user should equal our basic-auth principal.
if [ "$SBX_USER" != "$DEMO_BASIC_AUTH_USER" ]; then
  echo "ERROR: Caddy's X-Demo-User injection is broken."
  echo "       basic auth user = $DEMO_BASIC_AUTH_USER"
  echo "       service saw     = $SBX_USER"
  exit 1
fi
echo "✓ X-Demo-User correctly injected from basic auth principal"


# --- 5. Demo UI carries the Track N·N2b NGSI-LD toggle + SDM builders ------
# Static HTML check, no clicks needed: the deployed demo-site must offer
# the per-scenario `ngsiLd.build()` projection and the global toggle, or
# N·N2b hasn't actually shipped to the box this smoke is pointing at.
step "5. demo-site carries NGSI-LD toggle + SDM scenario builders"
# --compressed is required: Caddy serves /srv/demo-site/index.html with
# gzip/brotli by default. Without it curl returns the compressed bytes
# and every grep below false-fails on the live page.
# Capture BOTH body and HTTP status so a 4xx/5xx or an empty body gives
# us something concrete instead of 'missing N·N2b'.
CURL_STATUS=$(curl -s --max-time 10 \
  -H "Accept-Encoding: identity" \
  -u "$AUTH" \
  -w "%{http_code}" -o /tmp/demo-smoke-page "$ORIGIN/")
PAGE=$(cat /tmp/demo-smoke-page)
echo "  fetch: http=$CURL_STATUS  bytes=${#PAGE}"
if [ "$CURL_STATUS" != "200" ]; then
  echo "ERROR: fetch of $ORIGIN/ returned HTTP $CURL_STATUS. First 400 bytes:"
  head -c 400 /tmp/demo-smoke-page; echo
  exit 1
fi
echo "$PAGE" | grep -q 'id="ngsi-toggle"' \
  || { echo "ERROR: deployed demo-site is missing the NGSI-LD toggle (N·N2b not shipped). PAGE size=${#PAGE}. First 400 bytes:";
       head -c 400 /tmp/demo-smoke-page; echo;
       echo "ids in response:"; grep -o 'id="[^"]*"' /tmp/demo-smoke-page | sort -u | head -20;
       exit 1; }
echo "$PAGE" | grep -q 'urn:ngsi-ld:Invoice:' \
  || { echo "ERROR: deployed demo-site is missing the Invoice SDM builder"; exit 1; }
echo "$PAGE" | grep -q 'urn:ngsi-ld:Shipment:' \
  || { echo "ERROR: deployed demo-site is missing the Shipment SDM builder"; exit 1; }
echo "$PAGE" | grep -q 'urn:ngsi-ld:BatchRelease:' \
  || { echo "ERROR: deployed demo-site is missing the BatchRelease SDM builder"; exit 1; }
echo "$PAGE" | grep -q 'urn:ngsi-ld:ReinsuranceSettlement:' \
  || { echo "ERROR: deployed demo-site is missing the ReinsuranceSettlement SDM builder"; exit 1; }
# SDM discipline canary: parties must be Relationships to Organization
# URNs, not inline name/LEI blobs. If a future edit drops this, catch it.
echo "$PAGE" | grep -q 'urn:ngsi-ld:Organization:' \
  || { echo "ERROR: deployed demo-site doesn't emit Organization URNs (SDM discipline broken)"; exit 1; }
echo "✓ NGSI-LD toggle + 4 SDM scenario builders + Organization URNs present"

printf '\n✓ demo smoke tier-A passed\n'
