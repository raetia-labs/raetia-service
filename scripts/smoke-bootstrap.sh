#!/usr/bin/env bash
#
# One-time setup for the CI smoke sentinel. Creates:
#   - a tenant bound to a known LEI (default: Novartis AG) with display
#     "ci-smoke-sentinel"
#   - one ed25519 signing key under that tenant
#
# Run this ONCE from your laptop against api.raetia.swiss, then store the
# printed UUIDs in GitHub repo secrets as SMOKE_TENANT_ID and SMOKE_KEY_ID.
# SMOKE_WRITE_KEY is whichever service write key you want CI to use (main
# write key is OK for Phase A; move to a scoped token when the service
# supports per-key scopes).
#
# Required:
#   RAETIA_URL
#   RAETIA_WRITE_KEY

set -euo pipefail

: "${RAETIA_URL:?RAETIA_URL must be set}"
: "${RAETIA_WRITE_KEY:?RAETIA_WRITE_KEY must be set}"

API="${RAETIA_URL%/}"
# MUST equal smoke.sh step 7's SANDBOX_LEI — sandbox provisioning requires
# a non-sandbox anchor tenant bound to the same LEI, so the sentinel has
# to carry it. Changing one side without the other breaks step 7 silently.
# GLEIF Americas (the GLEIF Foundation's own LEI) is a convenient choice
# because the smoke script already resolves it for step 2 (GLEIF
# reachability), so we aren't inflating the LEI surface we depend on.
LEI="${SMOKE_SENTINEL_LEI:-254900OPPU84GM83MG36}"
DISPLAY="${SMOKE_SENTINEL_DISPLAY:-ci-smoke-sentinel}"

echo "creating sentinel tenant (display=$DISPLAY, lei=$LEI)…"
TMP_HEADERS=$(mktemp)
TENANT_RESP=$(curl -s -D "$TMP_HEADERS" -X POST "$API/v1/tenants" \
  -H "X-Raetia-Key: $RAETIA_WRITE_KEY" \
  -H "Content-Type: application/json" \
  -d "$(jq -cn --arg d "$DISPLAY" --arg lei "$LEI" '{display:$d, lei:$lei}')")
HTTP_STATUS=$(awk 'NR==1{print $2}' "$TMP_HEADERS")
rm -f "$TMP_HEADERS"

TENANT_ID=$(echo "$TENANT_RESP" | jq -r '.tenant_id // empty' 2>/dev/null || true)

if [ -z "$TENANT_ID" ] && [ "$HTTP_STATUS" = "409" ]; then
  echo "tenant for LEI $LEI already exists — looking it up"
  TENANT_ID=$(curl -sf "$API/v1/tenants" -H "X-Raetia-Key: $RAETIA_WRITE_KEY" \
    | jq -r --arg lei "$LEI" '.[] | select(.lei == $lei) | .tenant_id' \
    | head -n1)
fi

if [ -z "$TENANT_ID" ]; then
  echo "tenant create failed (HTTP $HTTP_STATUS). Response body:"
  echo "$TENANT_RESP"
  exit 1
fi

echo "tenant_id=$TENANT_ID"

echo "creating sentinel key…"
KEY_RESP=$(curl -sf -X POST "$API/v1/keys" \
  -H "X-Raetia-Key: $RAETIA_WRITE_KEY" \
  -H "Content-Type: application/json" \
  -d "$(jq -cn --arg tid "$TENANT_ID" '{tenant_id:$tid, kty:"ed25519", purpose:"sign"}')")

KEY_ID=$(echo "$KEY_RESP" | jq -r '.key_id')
PUB=$(echo "$KEY_RESP" | jq -r '.public_key_b64')

echo "key_id=$KEY_ID"
echo "public_key_b64=$PUB"

cat <<EOF

────────────────────────────────────────────────────────────────────
Now store these in GitHub repo secrets (Settings → Secrets → Actions):

  SMOKE_TENANT_ID   ${TENANT_ID}
  SMOKE_KEY_ID      ${KEY_ID}
  SMOKE_WRITE_KEY   <your service write key; keep in password manager>

The public key above is informational — it is useful if a counterparty
wants to independently verify a smoke signature.
────────────────────────────────────────────────────────────────────
EOF
