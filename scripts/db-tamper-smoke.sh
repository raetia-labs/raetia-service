#!/usr/bin/env bash
#
# Tier-2 smoke: prove the hash-chain actually catches tampering.
#
# Runs on the VPS (not the GHA runner) because it needs direct Postgres
# access. The flow:
#
#   1. pick a non-bootstrap event for the sentinel tenant
#   2. capture its original `actor` + `metadata` so we can restore
#   3. UPDATE one byte of `actor` via psql — no hash recomputation
#   4. call GET /v1/verify?tenant_id=sentinel over HTTP
#   5. assert ok=false AND tampered_at_seq matches the row we touched
#   6. restore the row (always — via EXIT trap)
#   7. call GET /v1/verify again — assert ok=true
#
# What this catches that the HTTP smoke doesn't:
#   - a canonicalization regression (e.g. adding a field to EventBody
#     without migrating stored events) silently breaks chain verification.
#     The HTTP smoke uses a fresh sentinel each run so stale state would
#     be masked. This test reads existing persistent state.
#   - a chain-linkage bug (prev_hash vs hash concatenation order) would
#     produce ok=true even for tampered rows — caught here.
#
# Required env (set by the CI job):
#   SMOKE_URL         — https://api.raetia.swiss
#   SMOKE_WRITE_KEY   — service write key
#   SMOKE_TENANT_ID   — sentinel tenant uuid
#   POSTGRES_USER     — for psql (from .env)
#   POSTGRES_DB       — for psql (from .env)
#
# Safe to re-run; idempotent through the EXIT trap.

set -euo pipefail

: "${SMOKE_URL:?SMOKE_URL must be set}"
: "${SMOKE_WRITE_KEY:?SMOKE_WRITE_KEY must be set}"
: "${SMOKE_TENANT_ID:?SMOKE_TENANT_ID must be set}"
: "${POSTGRES_USER:?POSTGRES_USER must be set (from /opt/raetia-deploy/.env)}"
: "${POSTGRES_DB:?POSTGRES_DB must be set (from /opt/raetia-deploy/.env)}"

API="${SMOKE_URL%/}"
COMPOSE="docker compose -f /opt/raetia-deploy/compose/docker-compose.yml --env-file /opt/raetia-deploy/.env"

# Run a psql command inside the postgres container, suppressing the banner.
psql_q() {
  $COMPOSE exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -t -A -c "$1"
}

step() { printf '\n=== %s ===\n' "$1"; }

# --- 1. pick a non-bootstrap event ------------------------------------------
step "1. select victim row"
TAMPER_SEQ=$(psql_q "SELECT seq FROM events
                     WHERE tenant_id = '$SMOKE_TENANT_ID'
                     ORDER BY seq ASC OFFSET 1 LIMIT 1;" | tr -d '[:space:]')
if [ -z "$TAMPER_SEQ" ]; then
  echo "ERROR: sentinel tenant has <2 events — HTTP smoke should have added one. Re-run HTTP smoke first."
  exit 1
fi
echo "will tamper event seq=$TAMPER_SEQ"

# --- 2. capture original ----------------------------------------------------
step "2. capture original row state"
ORIGINAL_ACTOR=$(psql_q "SELECT actor FROM events
                         WHERE tenant_id = '$SMOKE_TENANT_ID' AND seq = $TAMPER_SEQ;" | tr -d '\n')
if [ -z "$ORIGINAL_ACTOR" ]; then
  echo "ERROR: couldn't read original actor for seq=$TAMPER_SEQ"
  exit 1
fi
# Mask in output — the actor can be a user identifier
echo "original actor length: ${#ORIGINAL_ACTOR} chars"

# --- 3. install restore trap BEFORE tampering -------------------------------
# If anything goes wrong below, we restore the row on exit. The trap uses
# a function so we can print clearly.
restore_row() {
  local rc=$?
  psql_q "UPDATE events SET actor = \$\$${ORIGINAL_ACTOR}\$\$
          WHERE tenant_id = '$SMOKE_TENANT_ID' AND seq = $TAMPER_SEQ;" >/dev/null || true
  echo "row restored (exit code $rc)"
}
trap restore_row EXIT

# --- 4. tamper --------------------------------------------------------------
step "3. tamper"
# Use a distinctive marker so if restore fails, operators spot it immediately.
MARKER="TAMPERED-BY-SMOKE-$(date -u +%s)"
psql_q "UPDATE events SET actor = '$MARKER'
        WHERE tenant_id = '$SMOKE_TENANT_ID' AND seq = $TAMPER_SEQ;" >/dev/null
echo "row seq=$TAMPER_SEQ now has actor=$MARKER"

# --- 5. verify over HTTP: should report TAMPERED ----------------------------
step "4. GET /v1/verify — expect ok=false at seq=$TAMPER_SEQ"
RESP=$(curl -sf --max-time 15 \
  -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
  "$API/v1/verify?tenant_id=$SMOKE_TENANT_ID")

OK_FLAG=$(echo "$RESP" | jq -r '.ok')
# The service returns `first_bad_seq` on the VerifyResponse — accept
# `tampered_at_seq` too as a future-proofing fallback.
GOT_SEQ=$(echo "$RESP" | jq -r '.first_bad_seq // .tampered_at_seq // "null"')

if [ "$OK_FLAG" != "false" ]; then
  echo "ERROR: chain reported INTACT despite row tamper — this is a correctness regression."
  echo "Response: $RESP"
  exit 1
fi
if [ "$GOT_SEQ" != "$TAMPER_SEQ" ]; then
  echo "ERROR: chain flagged tamper at seq=$GOT_SEQ, but we tampered seq=$TAMPER_SEQ."
  echo "Response: $RESP"
  exit 1
fi
echo "✓ chain correctly flagged tamper at seq=$GOT_SEQ"

# --- 6. restore happens via EXIT trap ---------------------------------------

# --- 7. verify again: should be INTACT again --------------------------------
# Explicit restore here so we can verify before the trap runs on exit.
restore_row_now() {
  psql_q "UPDATE events SET actor = \$\$${ORIGINAL_ACTOR}\$\$
          WHERE tenant_id = '$SMOKE_TENANT_ID' AND seq = $TAMPER_SEQ;" >/dev/null
}
step "5. restore + GET /v1/verify — expect ok=true again"
restore_row_now
RESP2=$(curl -sf --max-time 15 \
  -H "X-Raetia-Key: $SMOKE_WRITE_KEY" \
  "$API/v1/verify?tenant_id=$SMOKE_TENANT_ID")
OK_FLAG2=$(echo "$RESP2" | jq -r '.ok')
if [ "$OK_FLAG2" != "true" ]; then
  echo "ERROR: chain still reports TAMPERED after restore — the row didn't get restored cleanly."
  echo "Response: $RESP2"
  exit 1
fi
echo "✓ chain back to INTACT after restore"

# Trap will also run but it's idempotent.
printf '\n✓ db-tamper-smoke passed\n'
