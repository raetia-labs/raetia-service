#!/usr/bin/env bash
#
# wait-for-service-health.sh — poll a URL until it returns 2xx or the budget
# runs out. Returns 0 on success, 1 on timeout, 2 on usage error.
#
# Phase B·O task #13: the rollback workflow uses this to verify that
# restoring the previous image actually brought the service back. Without
# this check, rollback reports success any time the `docker compose up`
# command completes, regardless of whether /health is reachable. The
# 2026-12-22 OpenBao-sealed incident showed why: the image was fine, but
# the environment (sealed vault) kept the service 502-ing behind Caddy;
# rollback reported green while a pilot would have seen a dead site.
#
# Usage:
#   wait-for-service-health.sh <url> [max_attempts] [interval_secs]
#
# Defaults: 24 attempts, 5s interval ≈ 2 min budget.
#
# Network errors (DNS failure, connection refused, timeout) are treated
# the same as non-2xx and keep polling within the budget — this is the
# correct shape for a post-deploy probe where the service may need a few
# seconds to bind the port or Caddy a few seconds to pick up the
# upstream. Only a sustained failure across the full budget is a real
# escalation.
#
# Testable locally:
#   ./wait-for-service-health.sh https://api.raetia.swiss/health 3 1   # green
#   ./wait-for-service-health.sh https://httpstat.us/503 3 1          # red

set -euo pipefail

URL="${1:-}"
MAX_ATTEMPTS="${2:-24}"
INTERVAL="${3:-5}"

if [ -z "$URL" ]; then
  echo "usage: $0 <url> [max_attempts] [interval_secs]" >&2
  exit 2
fi

echo "probing $URL every ${INTERVAL}s, up to ${MAX_ATTEMPTS} attempts (~$((MAX_ATTEMPTS * INTERVAL))s budget)"

for i in $(seq 1 "$MAX_ATTEMPTS"); do
  # `-w '%{http_code}'` prints the HTTP status to stdout. curl ALREADY
  # emits "000" to that same placeholder when the connection never
  # succeeded (DNS failure, refused, TLS error, timeout), so we don't
  # need an `|| echo "000"` fallback — that would double-print on real
  # transport failures and give "000000" in the logs. `|| true` keeps
  # `set -e` happy for the non-zero curl exit on those failures.
  STATUS=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "$URL" 2>/dev/null || true)
  STATUS="${STATUS:-000}"

  if [ "$STATUS" -ge 200 ] && [ "$STATUS" -lt 300 ]; then
    echo "attempt $i/$MAX_ATTEMPTS: HTTP $STATUS — healthy"
    exit 0
  fi

  echo "attempt $i/$MAX_ATTEMPTS: HTTP $STATUS — not yet healthy"
  if [ "$i" -lt "$MAX_ATTEMPTS" ]; then
    sleep "$INTERVAL"
  fi
done

# ::error:: is the GitHub Actions annotation that surfaces as a red
# banner at the top of the workflow summary. GitHub emails the repo
# owner on any failed workflow regardless, but the annotation makes the
# root cause obvious without having to open the log.
echo >&2
echo "::error::service at $URL never returned 2xx within $((MAX_ATTEMPTS * INTERVAL))s — operator intervention required (rollback restored the image but the service is still unhealthy)" >&2
exit 1
