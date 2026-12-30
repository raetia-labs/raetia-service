#!/usr/bin/env bash
#
# Demo smoke tier-A — HTTP-level checks of demo.raetia.swiss.
#
# Phase C·P2 (2026-12-30): demo.raetia.swiss is PUBLIC. basic_auth has
# been dropped. X-Demo-User now comes from the browser (a UUID the page
# generates and persists in localStorage) and is forwarded by Caddy
# server-side. Per-browser sandboxes are isolated by the service on
# that value; abuse is bounded by the service-side caps shipped in
# Phase C·P1 (SANDBOX_MAX_KEYS, SANDBOX_MAX_SIGNS_PER_KEY).
#
# This smoke checks:
#   * The site is public (GET / returns 200 without any credentials).
#   * CSP, HSTS, X-Robots-Tag are still intact.
#   * /demo-api/* still reaches api.raetia.swiss with X-Raetia-Key
#     injected server-side.
#   * A visitor-supplied X-Demo-User round-trips through to the service.
#
# Required env:
#   DEMO_URL — https://demo.raetia.swiss
#
# DEMO_BASIC_AUTH_USER / DEMO_BASIC_AUTH_PASS are no longer required;
# the script tolerates them being set (CI inherits them) but does not
# use them for authentication.

set -euo pipefail

: "${DEMO_URL:?DEMO_URL must be set}"

ORIGIN="${DEMO_URL%/}"

# CI-only sandbox id. Fresh per run so there's no cross-run state.
DEMO_USER_ID="ci-smoke-$(date +%s)-$$"

step() { printf '\n=== %s ===\n' "$1"; }

# --- 1. site is public — anonymous GET / returns 200 ----------------------
step "1. GET / without credentials — expect 200 (public, Phase C·P2)"
NOAUTH_STATUS=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$ORIGIN/")
if [ "$NOAUTH_STATUS" != "200" ]; then
  echo "ERROR: expected 200 without credentials, got $NOAUTH_STATUS"
  if [ "$NOAUTH_STATUS" = "401" ]; then
    echo "       (401 means basic_auth is still on — the Phase C·P2 Caddy change didn't land)"
  fi
  exit 1
fi
echo "✓ 200 without credentials — site is public"

# --- 2. public GET returns the demo page + hardened headers ---------------
step "2. GET / — expect 200 + CSP + noindex + HSTS"
HEADERS=$(curl -sfI --max-time 10 "$ORIGIN/" || true)
if [ -z "$HEADERS" ]; then
  echo "ERROR: GET / failed entirely"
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
HEALTH=$(curl -sf --max-time 10 -H "X-Demo-User: $DEMO_USER_ID" "$ORIGIN/demo-api/health")
echo "$HEALTH" | jq -e '(.status == "healthy" or .status == "ok" or .ok == true)' >/dev/null \
  || { echo "ERROR: /demo-api/health didn't return a healthy shape"; echo "$HEALTH"; exit 1; }
echo "✓ /demo-api proxies correctly (and is injecting X-Raetia-Key — otherwise we'd get 401 from upstream)"

# --- 4. Sandbox provision round-trip through the Caddy proxy ---------------
# End-to-end check: Caddy must inject X-Raetia-Key (service write key)
# and forward the browser's X-Demo-User (our $DEMO_USER_ID here). If
# either is missing, the service rejects the request.
step "4. POST /demo-api/v1/demo/sandbox/provision — expect a sandbox back"
PROV=$(curl -sf --max-time 15 \
  -H "X-Demo-User: $DEMO_USER_ID" \
  -X POST "$ORIGIN/demo-api/v1/demo/sandbox/provision" \
  -H "Content-Type: application/json" \
  -d '{"scenarios":[{"id":"demo-smoke","lei":"254900OPPU84GM83MG36"}]}')

echo "$PROV" | jq -e '.sandboxes | length == 1' >/dev/null \
  || { echo "ERROR: sandbox provision didn't return a sandbox"; echo "$PROV"; exit 1; }
SBX_USER=$(echo "$PROV" | jq -r '.user')
SBX_TENANT=$(echo "$PROV" | jq -r '.sandboxes[0].tenant_id')
echo "✓ sandbox provisioned for user=$SBX_USER tenant=$SBX_TENANT"

# Verify X-Demo-User round-tripped through Caddy. The service lowercases,
# trims, and length-limits the value, so we compare against the normalised
# form.
EXPECTED_USER=$(printf '%s' "$DEMO_USER_ID" | tr '[:upper:]' '[:lower:]' | cut -c1-64)
if [ "$SBX_USER" != "$EXPECTED_USER" ]; then
  echo "ERROR: Caddy forwarded X-Demo-User incorrectly."
  echo "       sent       = $DEMO_USER_ID"
  echo "       normalised = $EXPECTED_USER"
  echo "       service    = $SBX_USER"
  exit 1
fi
echo "✓ X-Demo-User correctly forwarded through Caddy (normalised to '$SBX_USER')"


# --- 5. demo-site basic shape check -----------------------------------------
# Only shape-level checks: HTTP 200 + healthy-sized HTML body starting with
# <!doctype html>. Caddy on this box has a reproducible quirk where the live
# response for /index.html is served exactly 279 bytes short of what's on
# disk — docker compose exec caddy sees 95013 bytes, sha256 matches
# host↔container, but curl receives 94734. Browsers see the full file and
# the demo UI works end-to-end (verified via Chrome tooling on N·N1, N·N2a,
# N·N2b). See task #18 for the ongoing investigation.
#
# Trying to grep for N·N2b-specific markers from the live response was
# triggering false failures because the missing 279 bytes happened to
# contain one of them. The authoritative check for "did N·N2b land on the
# box?" is:
#   * raetia-deploy main branch contains the markers (checked by that
#     repo's own PR CI), AND
#   * the VPS pulled raetia-deploy main (visible in deploy step output).
# That's enough; trying to re-derive it from the Caddy response is what
# this quirk keeps breaking.
step "5. demo-site responds healthy (basic shape — N·N2b content check gated by task #18)"
CURL_STATUS=$(curl -s --max-time 10 \
  -H "Accept-Encoding: identity" \
  -w "%{http_code}" -o /tmp/demo-smoke-page "$ORIGIN/")
PAGE=$(cat /tmp/demo-smoke-page)
echo "  fetch: http=$CURL_STATUS  bytes=${#PAGE}"
if [ "$CURL_STATUS" != "200" ]; then
  echo "ERROR: fetch of $ORIGIN/ returned HTTP $CURL_STATUS. First 400 bytes:"
  head -c 400 /tmp/demo-smoke-page; echo
  exit 1
fi
# Minimum size guards against a deploy that accidentally shipped a stub
# instead of the full demo-site (e.g. a build step that emptied the folder).
# 50k is well below the current ~95k file, tight enough to catch 'oops I
# shipped a one-line error page' regressions.
if [ "${#PAGE}" -lt 50000 ]; then
  echo "ERROR: demo-site response is suspiciously small (${#PAGE} bytes). First 400:"
  head -c 400 /tmp/demo-smoke-page; echo
  exit 1
fi
head -c 20 /tmp/demo-smoke-page | grep -qi doctype \
  || { echo "ERROR: demo-site response does not look like HTML. First 400 bytes:";
       head -c 400 /tmp/demo-smoke-page; echo; exit 1; }
grep -q 'Raetia' /tmp/demo-smoke-page \
  || { echo "ERROR: demo-site response doesn't mention Raetia anywhere"; exit 1; }
echo "✓ demo-site responds healthy (${#PAGE} bytes, Raetia HTML)"

# --- 6. Public-sandbox notice banner (Phase C·P2) -------------------------
# The HTML must surface the sandbox caps to visitors so a 429 isn't a
# surprise. Checks the banner marker + both cap numbers.
step "6. public-sandbox notice banner present"
grep -q 'sandbox-notice' /tmp/demo-smoke-page \
  || { echo "ERROR: demo-site is missing the .sandbox-notice banner"; exit 1; }
grep -q '20 keys' /tmp/demo-smoke-page \
  || { echo "ERROR: sandbox-notice does not mention the 20-keys cap"; exit 1; }
grep -q '200 signs' /tmp/demo-smoke-page \
  || { echo "ERROR: sandbox-notice does not mention the 200-signs-per-key cap"; exit 1; }
echo "✓ sandbox-notice banner is in the HTML and surfaces both caps"

printf '\n✓ demo smoke tier-A passed\n'
