# raetia-service

Rust service for Raetia — secrets and key management for application providers,
with built-in verified-entity identity (P-LEI primary, vLEI secondary) and
attributable, hash-chained provenance.

**Status:** Pre-incorporation. Bootstrap. Phase A PoC in progress.

## Layout

```
crates/
  common/         # shared types (TenantId, KeyId, Event with SHA-256 chain)
  service/        # axum HTTP service, sqlx, routes, config
scripts/          # bash smokes (smoke.sh, demo-smoke.sh, …)
demo-ui-smoke/    # Playwright headless smoke of demo.raetia.swiss — see its own README.md
docs/             # architecture, deploy runbook, NGSI-LD contract, build log
```

Postgres schema is under `crates/service/migrations/`.

## Prerequisites

- Rust 1.83 (pinned via `rust-toolchain.toml`)
- Postgres 16+
- OpenBao (MPL 2.0) — local Docker is fine for dev

## Quick start (dev)

```sh
# 1. bring up Postgres + OpenBao via raetia-deploy (see that repo)
# 2. set env
export DATABASE_URL=postgres://raetia:raetia@localhost:5432/raetia
export OPENBAO_ADDR=http://localhost:8200
export OPENBAO_TOKEN=dev-root-token
export BIND=0.0.0.0:8080

# 3. run migrations and start
cargo run -p raetia-service
```

## Testing

Three layers, each with its own home:

| Layer                         | What it covers                                                                        | How to run locally                                        |
| ----------------------------- | ------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| Service unit + integration    | Rust crate tests (routes, NGSI-LD wrap, chain hashing, …)                             | `cargo test --workspace`                                  |
| Service smoke (tier-A)        | Live `api.raetia.swiss` HTTP contract — sign → verify → tamper, NGSI-LD context routes | `bash scripts/smoke.sh` (needs the `SMOKE_*` env vars)    |
| Demo smoke (tier-A)           | Live `demo.raetia.swiss` HTTP surface — Caddy site, `/demo-api` proxy                 | `bash scripts/demo-smoke.sh` (no auth — public sandbox since Phase C·P2)  |
| Demo UI smoke (tier-B)        | Live `demo.raetia.swiss` JavaScript — NGSI-LD toggle, sign/verify/tamper in each scenario | `cd demo-ui-smoke && npx playwright test` — see [`demo-ui-smoke/README.md`](demo-ui-smoke/README.md) |

All four run in CI on every push to `main`; the demo smokes are also
tagged `workflow_dispatch` so you can rerun them without an empty
commit.

## Endpoints

Live, machine-readable OpenAPI 3.1 reference:

- **Spec:** <https://api.raetia.swiss/openapi.json>
- **Swagger UI:** <https://api.raetia.swiss/docs>
- **Figurative walkthrough:** <https://raetia.swiss/how-it-works.html>

Quick reference (all 12 operations are in the spec above):

| Tag        | Method | Path                              | Auth          | Purpose |
|------------|--------|-----------------------------------|---------------|---------|
| health     | GET    | /health                           | public        | liveness |
| tenants    | POST   | /v1/tenants                       | X-Raetia-Key  | create tenant, bind to a GLEIF LEI (+ optional OpenCorporates P-LEI) |
| tenants    | GET    | /v1/tenants                       | public        | list real (non-sandbox) tenants |
| keys       | POST   | /v1/keys                          | X-Raetia-Key  | generate Ed25519 key in OpenBao; return public half |
| keys       | GET    | /v1/keys                          | public        | list keys (optional tenant filter) |
| keys       | GET    | /v1/keys/{key_id}                 | public        | fetch one key + tenant cert, if any |
| sign       | POST   | /v1/sign                          | X-Raetia-Key  | sign payload (JCS or raw), append hash-chained event |
| events     | GET    | /v1/events                        | public        | export the tenant's event chain |
| verify     | GET    | /v1/verify                        | public        | re-walk the chain, report first mismatch |
| verify     | POST   | /v1/verify-signature              | public        | independent signature re-verify (anyone can call) |
| verify     | POST   | /v1/verify-cert-chain             | public        | tenant X.509 cert → Raetia Root chain check |
| well-known | GET    | /.well-known/raetia-ca-root.pem   | public        | Raetia Root CA in PEM form (trust anchor) |

Feature-gated and not in the production spec: `/v1/demo/*` (compiled
only with `--features demo`, used by the sandbox at demo.raetia.swiss).

## Identity binding

Every tenant row carries a verified-entity identifier:

- **P-LEI** (primary) — fetched from OpenCorporates, cached, revalidated daily
- **vLEI** (secondary) — ACDC from the GLEIF ecosystem, via the Python KERI
  sidecar until Keriox is production-ready

A `/v1/sign` call is refused if the tenant's P-LEI or vLEI is not currently
verified.

## Provenance envelope

Every signing operation appends one immutable row to `events`:

```
event_id, tenant_id, actor, key_id, action,
payload_hash, policy_ref, result,
prev_hash, this_hash, created_at
```

`this_hash = SHA-256(prev_hash || canonical(event_body))`. `/v1/verify` walks
the chain for a tenant and reports the first row where the recomputed hash
does not match.

## License

Apache 2.0. See `LICENSE`.
