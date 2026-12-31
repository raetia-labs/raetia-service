# Raetia — architecture

> As-built at the end of Phase B · E1a (Stage 4) + Phase B · O first
> wave (tasks #9–#13). Where the design points ahead (Phase B · E3
> vLEI, Phase C QTSP, Phase C KMS auto-unseal, etc.) the forward-looking
> piece is marked explicitly so readers can tell what is live from what
> is planned.
>
> Sibling docs: [`BUILD-LOG.md`](./BUILD-LOG.md) (session-by-session
> history), [`DEPLOY.md`](./DEPLOY.md) (VPS runbook: what we ran on the
> live host, in order, plus day-to-day ops and gotchas),
> [`eidas/pki.md`](./eidas/pki.md) (regulator-facing writeup of the
> Raetia PKI — trust anchor, tenant cert subject encoding, issuance
> and verification flows, standards alignment),
> [`FUTURE-EXTENSIONS.md`](./FUTURE-EXTENSIONS.md) (parked product
> directions for after the intended product ships and an investor is
> in — not an active roadmap).

---

## 1. System at a glance

```
                                                                                  pilots / counterparties
                                                                                  verify independently
                                                                                  with only the public key
                                                                                   ▲
                                                                                   │
                        ┌────────────────────────────────────────────┐             │
                        │                       VPS                   │            │
 user / raetiactl /      │                                            │            │
 investor ───HTTPS──┐    │   ┌──────────┐    ┌───────────────────┐    │            │
                    ├───▶│──▶│  Caddy   │────▶│   raetia-service │─┐  │            │
 demo viewer ───────┘    │   │ (tls, auth│    │   (axum, Rust)   │ │  │            │
                        │   │  reverse  │    └───────────────────┘ │  │            │
                        │   │   proxy)  │             │            │  │            │
                        │   └──────────┘             │            │  │            │
                        │          │                 │            │  │            │
                        │          │         ┌───────▼───────┐    │  │            │
                        │          │         │   OpenBao     │    │  │            │
                        │          │         │  (transit +   │◀───┘  │            │
                        │          │         │    pki)       │       │            │
                        │          │         └───────────────┘       │            │
                        │          │                 │                │            │
                        │          │                 │                │            │
                        │          └─────────────▶ Postgres  ◀────────┘            │
                        │                                                          │
                        └──────────────────────────────────────────────────────────┘
                                                                                   │
                                                                                   ▼
                                                                   GLEIF (api.gleif.org)
                                                                   OpenCorporates (api.opencorporates.com)
```

Three tenants of knowledge in this diagram:

- **Caddy** is the only inbound termination point. Nothing talks to the
  service process directly from outside the VPS.
- **OpenBao** is the only place private key material lives — neither the
  service nor the DB ever sees a private key.
- **Postgres** holds tenants, keys (metadata + public JWK + eventually the
  cert), events (the hash chain) and delegations.

External dependencies are read-only lookups (GLEIF, OpenCorporates) for
identity binding at tenant-creation time.

---

## 2. Components

### 2.1 raetia-service (Rust / axum)

| Module | Role |
| --- | --- |
| `routes/health` | Liveness + readiness. Called by Caddy healthcheck, external smoke. |
| `routes/tenants` | `POST /v1/tenants` with GLEIF and/or OpenCorporates binding; `GET /v1/tenants` (excludes sandboxes). |
| `routes/keys` | `POST /v1/keys` creates an Ed25519 key in OpenBao transit AND issues a tenant X.509 cert via `pki::issue_cert_for_key` (best-effort — a cert-issuance failure does not fail the key creation). `GET /v1/keys` lists and surfaces `cert_pem` / `cert_serial_hex` / `cert_not_after` / `cert_issuer_kind`. `GET /v1/keys/{key_id}` returns one row (same shape) for `raetiactl key cert` and task #7's demo cert-viewer modal. |
| `routes/sign` | `POST /v1/sign`, `GET /v1/events`, `GET /v1/verify`. Sign appends a hash-chained event (see §4.3). |
| `routes/verify_signature` | `POST /v1/verify-signature` — unauth, counterparty-facing, verifies a signature against a stored public key using `ed25519-dalek`. |
| `routes/verify_cert_chain` | `POST /v1/verify-cert-chain` — unauth, verifies a presented leaf certificate chains to the loaded Raetia Root CA via `pki::verify_leaf_against_ca`. Called by the demo counterparty modal and by anyone standing up their own trust-chain verifier. 503 if the service instance has no CA loaded. |
| `routes/well_known` | `GET /.well-known/raetia-ca-root.pem` — unauth, cacheable, serves the Raetia Root CA with a SHA-256 fingerprint response header. Public trust-anchor discovery for pilots and tooling. |
| `routes/demo` | `POST /v1/demo/sandbox/provision`, `POST /v1/demo/sandbox/reset`. Gated behind the `demo` Cargo feature. |
| `auth.rs` | Middleware enforcing `X-Raetia-Key` on mutating methods. `verify-signature` is exempted. |
| `openbao.rs` | Thin wrapper over `vaultrs` for transit; raw reqwest for `pki/sign/<role>`. |
| `pki.rs` | Loads the Raetia Root CA from disk; exposes `TrustAnchors` registry; `verify_tenant_cert()` parse + validity + issuer-DN match + LEI extraction; `build_tenant_tbs()` + `assemble_tenant_csr()` as the PKCS#10 primitives; `issue_cert_for_key()` as the end-to-end orchestrator (TBS → transit sign → CSR assembly → PKI sign → parse). |
| `identity/gleif.rs` | HTTP client for `api.gleif.org/api/v1/lei-records/<lei>`. |
| `identity/opencorporates.rs` | HTTP client for `api.opencorporates.com/v0.4/companies/<j>/<n>`. |

### 2.2 OpenBao

Runs inside the VPS compose stack. Production mode: raft storage,
Shamir 3-of-5 unseal, must be unsealed after every restart with three
of the five shares.

Two secret engines mounted:

- **`transit/`** — Ed25519 keypair per tenant-key pair. Names follow
  `tenant-<tenant_uuid>-key-<key_uuid>`. The service holds a 72-hour
  periodic service token with a scoped policy that can only touch
  `transit/{keys,sign,verify,encrypt,decrypt}/tenant-*` and renew
  itself. Private keys never leave OpenBao.
- **`pki/`** — the Raetia Root CA. Same cert bytes as the file at
  `/opt/raetia-deploy/data/pki/raetia-ca-root.pem`, so pilots that
  pinned our SHA-256 fingerprint keep validating. One role,
  `tenant-signer`, configured with `allow_any_name=true`,
  `use_csr_common_name=true`, `use_csr_sans=true`, `max_ttl=17520h`
  (2 years).
  (Tenant cert issuance via `/pki/sign/tenant-signer` is a Stage 8C
  wiring change, not yet live.)

### 2.3 Postgres

| Table | Purpose |
| --- | --- |
| `tenants` | One row per onboarded legal entity. Carries `v_lei` (GLEIF), `p_lei` (OpenCorporates), `legal_name`, `display`, `is_sandbox`, `sandbox_owner`. Partial-unique indexes: one real tenant per LEI, but one sandbox per `(sandbox_owner, LEI)` pair. |
| `keys` | One row per tenant signing key. `openbao_ref` points to the transit key. `public_jwk` is a convenience copy of the public half. Phase B·E1a adds nullable `cert_der` / `cert_pem` / `cert_serial_hex` / `cert_not_before` / `cert_not_after` / `cert_issuer_kind` (soft-CHECKed to `'raetia-root' | 'vlei-qvi' | 'external'`). |
| `events` | Hash-chained log, one row per mutating operation. `prev_hash` + `hash` as 32-byte BYTEA. Global monotonic `seq` via `BIGSERIAL`. Chain starts with `prev_hash = 00…00`. |
| `delegations` | KERI/ACDC delegation credentials (Phase B+, scaffolded but dormant). |

All migrations are applied idempotently at service startup via `sqlx::migrate!`.

### 2.4 Caddy

Two site blocks:

- `api.raetia.swiss` — straight TLS-terminating reverse proxy to the
  service container on `:8080`. Encode + log, nothing fancy.
- `demo.raetia.swiss` — public sandbox (Phase C·P2, Dec 2026):
  - **No basic_auth.** The site is open to anyone with a browser.
    Each visitor's browser generates a UUID on first load and stores
    it in `localStorage`; the page forwards it in the `X-Demo-User`
    request header. That UUID is the sandbox namespace. Service-side
    caps (`SANDBOX_MAX_KEYS=20`, `SANDBOX_MAX_SIGNS_PER_KEY=200`)
    bound abuse, and the page's amber banner surfaces those caps so
    a 429 isn't a surprise.
  - **Strict security headers** set unconditionally: `Content-
    Security-Policy` (with `'unsafe-inline'` for script + style
    because the demo is a single authored HTML file; see the
    Caddyfile comment for the rationale), `X-Robots-Tag` noindex
    stack, `Strict-Transport-Security`, `X-Frame-Options: DENY`,
    `Referrer-Policy: no-referrer`, `X-Content-Type-Options`.
  - `handle_path /demo-api/*` does the reverse proxy to
    `api.raetia.swiss` and **injects two headers upstream**:
    `X-Raetia-Key` from the environment (`RAETIA_WRITE_KEY` — the
    same single write key the service holds; the demo does not have
    a separate key), `X-Demo-User` from the request's
    `X-Demo-User` header (the per-browser UUID). The service's
    `routes/demo.rs` lowercases, trims, length-limits and restricts
    the value to `[a-z0-9._-]{8,64}`, so a malformed header cannot
    escape the sandbox namespace.
  - `handle` (default) serves the static files out of
    `/srv/demo-site` — mounted from the compose host.

### 2.5 raetiactl (CLI)

- Thin wrapper over every HTTP endpoint.
- Config precedence: CLI flags > env (`RAETIA_URL`, `RAETIA_WRITE_KEY`) >
  `~/.raetiactl/config.toml`.
- Output: table by default, `--json` for scripting.
- The `lei lookup` subcommand hits `api.gleif.org` directly — no
  Raetia API key required for that one.
- `ca show` and `ca verify` cover trust-anchor discovery and
  chain verification against the Raetia Root — unauth, backed by
  `GET /.well-known/raetia-ca-root.pem`. `ca verify` uses
  `ed25519-dalek` to confirm the leaf's TBS signature verifies under
  the CA's Ed25519 public key, exits with code 2 on `INVALID` so
  scripts can gate on it.
- `key cert <key-id>` hits `GET /v1/keys/{key_id}` (new in
  Stage 3B), extracts `cert_pem`, and renders the same inspection
  table as `ca show` — same parse path, so field layout stays
  identical across the two commands.

### 2.6 Demo site (`raetia-deploy/demo-site/index.html`)

- Single HTML file with inline CSS + JS. No build step, no bundler.
- On load:
  1. `GET /demo-api/health` (service liveness).
  2. `GET /demo-api/v1/tenants` (anchor tenants — public history).
  3. `GET /demo-api/v1/keys?tenant_id=…` for each anchor tenant.
  4. `POST /demo-api/v1/demo/sandbox/provision` for the four
     scenario LEIs. Returns per-scenario `{tenant_id, key_id,
     public_key_b64, legal_name, v_lei}`.
- All subsequent Sign / Verify operations target the sandbox tenant,
  not the anchor.
- API-call inspector wraps the shared `api()` helper: every call
  pushes an entry with method, path, status, duration, pretty-printed
  request/response, and (for sign/verify/chain endpoints) a chip
  row of cryptographic highlights.

---

## 3. Trust model

### 3.1 The one-time trust anchor: Raetia Root CA

- Ed25519 keypair generated once at the project's start, lives at
  `/opt/raetia-deploy/data/pki/` and (as of Stage 8A) inside OpenBao's
  PKI mount.
- Subject: `C=CH, O=Raetia Labs AG, CN=Raetia Root CA`.
- Validity: 10 years.
- SHA-256 fingerprint published to pilots. Phase C migrates this to a
  QVI-issued intermediate; the on-disk root fingerprint stays the
  same during the migration window.

### 3.2 Pluggable trust anchors

`pki::TrustAnchors` is a registry of PEM certs with ids. Verification
code loops over all configured anchors and succeeds if any one trusts
the leaf. The fallback-free structure means Phase B · E3 can add:

- `gleif-vlei-root` — GLEIF's vLEI root cert
- `eu-lotl` — parsed periodically from the EU List of Trusted Lists
- QTSP intermediates — per partner

… without touching any verification call site.

### 3.3 Identity binding at tenant creation

`POST /v1/tenants` can accept `lei` (GLEIF) and/or `company_ref`
(jurisdiction + number, OpenCorporates). At least one authority is
required.

| Combination | Semantics |
| --- | --- |
| LEI only | regulated / public-company tenants. GLEIF `registration_status` must be `ISSUED`. |
| OpenCorporates only | SMEs without an LEI. The OC `current_status` must not indicate inactive. |
| Both | Strongest: we also assert the legal names match after normalisation (common suffixes stripped, alphanumeric-only compare). |

The chosen authority identifiers are persisted on the `tenants` row
(`v_lei`, `p_lei`) and surface everywhere the tenant appears.

### 3.4 Legal name → cert subject (ETSI 319 412-1)

When a cert is issued (Stage 8C), the subject uses the ETSI EN 319
412-1 shape:

```
CN = <legal_name>
O  = <legal_name>
C  = <country>
2.5.4.97 = LEIXG-<lei>   -- organizationIdentifier
```

`LEIXG-` is the fixed prefix for a GLEIF LEI per the standard. This
is what the Commission's reference libraries (DSS) expect to see —
verifiers in EU data spaces parse this field to extract the LEI.

---

## 4. Data flow

### 4.1 Tenant creation

```
client ─POST /v1/tenants {lei?, company_ref?, display?}─▶ service
    │
    │  if lei: GET api.gleif.org/api/v1/lei-records/<lei>
    │  if company_ref: GET api.opencorporates.com/v0.4/companies/<j>/<n>
    │
    │  if both: normalise_name(gleif.legal_name) == normalise_name(oc.name)
    │
    │  INSERT tenants (tenant_id, v_lei, p_lei, display, legal_name, metadata)
    ▼
  201 Created
  {tenant_id, display, lei, p_lei, gleif, opencorporates}
```

Legal name goes to the DB verbatim (as GLEIF reports it). `display` is
a human label the operator chooses or defaults to the legal name.

### 4.2 Key creation (Phase B·E1a Stage 2C — current path)

```
client ─POST /v1/keys {tenant_id, kty=ed25519, purpose=sign}─▶ service
    │
    │  (a) bao_name = tenant-<tenant_uuid>-key-<new_key_uuid>
    │  (b) openbao.create_ed25519(bao_name) → {public_key_b64, version}
    │  (c) INSERT keys (…, status='active', public_jwk={…x…})
    │
    │  (d) best-effort cert issuance:
    │       SELECT legal_name, v_lei, metadata.gleif.country FROM tenants
    │       build TenantCsrIdentity with ed25519_public_key = 32 raw bytes
    │       tbs = pki::build_tenant_tbs(identity)
    │       sig = openbao.sign(bao_name, tbs)
    │       csr = pki::assemble_tenant_csr(tbs, sig)
    │       cert_pem = openbao.pki_sign_csr(csr, legal_name)
    │       parse serial + notBefore + notAfter via x509_parser
    │       UPDATE keys SET cert_pem, cert_der, cert_serial_hex,
    │                       cert_not_before, cert_not_after,
    │                       cert_issuer_kind='raetia-root'
    │       (on any failure: log a warning, carry on)
    ▼
  201 Created
  {key_id, tenant_id, kty, status, openbao_ref,
   public_key_b64, version, created_at,
   cert_pem?, cert_serial_hex?, cert_not_after?}
```

Startup backfill (`main.rs::backfill_tenant_certs`) runs the exact
same (d) flow for every `cert_pem IS NULL AND status='active'` row
one time per boot — a steady-state service start logs "nothing to
do".

### 4.3 Signing

```
client ─POST /v1/sign {key_id, payload_b64, actor?, policy?}─▶ service
    │
    │  openbao.sign(bao_name, payload_bytes) → signature_bytes
    │
    │  tx BEGIN
    │    SELECT last event for tenant → prev_hash (or zeros if first)
    │    build EventBody { tenant_id, actor, authority, action='sign',
    │                      object='key:…', version=1, time=now,
    │                      key_ref=openbao_ref, policy, result='ok',
    │                      metadata={…} }
    │    canonical = canonical_json(event_body)
    │    hash      = sha256(prev_hash || canonical)
    │    INSERT events (seq=DEFAULT, …, prev_hash, hash)
    │  tx COMMIT
    │
    ▼
  200 OK
  {signature_b64, key_id, tenant_id,
   event: {seq, time, actor, authority, action, object, prev_hash_hex, hash_hex}}
```

The canonical-JSON function is deterministic over the event body:
tenant_id, actor, authority, action, object, version, time, key_ref,
policy, result, metadata. Field order matters because it is encoded
by `serde_json::to_vec`, which uses struct field declaration order.

### 4.4 Counterparty verification (unauthenticated)

```
counterparty ─POST /v1/verify-signature
              {key_id, payload_b64, signature_b64}─▶ service
    │
    │  (no X-Raetia-Key required — this endpoint is explicitly public)
    │
    │  SELECT keys JOIN tenants where key_id = …
    │  verifying_key = Ed25519::VerifyingKey::from_bytes(key.public_jwk.x)
    │  valid = verifying_key.verify(payload_bytes, signature_bytes)
    │
    ▼
  200 OK
  {valid, reason?, key_id, tenant_id,
   public_key_b64,
   tenant_authority: {tenant_id, legal_name, lei, p_lei}}
```

Any Ed25519 library on any platform can replay this verification
offline. The service's role is just to project identity context; the
cryptographic trust comes from the public key.

### 4.5 Chain verification

```
client ─GET /v1/verify?tenant_id=…─▶ service
    │
    │  SELECT * FROM events WHERE tenant_id = … ORDER BY seq ASC
    │
    │  expected_prev = 00…00 (32 bytes)
    │  for each row:
    │    if row.prev_hash != expected_prev: ok=false, first_bad_seq=row.seq
    │    computed = sha256(row.prev_hash || canonical(row))
    │    if computed != row.hash: ok=false, first_bad_seq=row.seq
    │    expected_prev = row.hash
    │
    ▼
  200 OK
  {ok, total_events, last_seq, last_hash_hex,
   first_bad_seq?, reason?}
```

Tier-2 smoke (`db-tamper-smoke.sh`) uses this endpoint against a
sentinel tenant whose chain has grown across many deploys, flips one
byte of a non-bootstrap event's `actor` column, asserts `ok=false` and
`first_bad_seq` matches the row touched, then restores.

### 4.6 Demo sandbox provisioning

Phase C·P2 (Dec 2026): the demo site is now a public sandbox. Each
browser generates a UUID on first visit and stores it in `localStorage`;
that UUID is the sandbox tenancy for the rest of the browser's life.

```
viewer's browser ─POST /demo-api/v1/demo/sandbox/provision─▶ Caddy
                                                            │
                   [add X-Raetia-Key: $RAETIA_WRITE_KEY]   │
                   [forward X-Demo-User from the request]   │
                                                            ▼
                                            api.raetia.swiss ─▶ service
                                                                     │
                                                                     │  demo_user(headers) → owner slug
                                                                     │  (lowercased, trimmed, [a-z0-9._-]{8,64})
                                                                     │
                                                                     │  for each scenario:
                                                                     │    find anchor tenant by LEI (must exist)
                                                                     │    find-or-create sandbox tenant (is_sandbox=true,
                                                                     │                                     sandbox_owner=owner)
                                                                     │    enforce SANDBOX_MAX_KEYS cap
                                                                     │    find-or-create key under sandbox
                                                                     ▼
                                              200 { user, sandboxes: [{scenario_id, tenant_id, key_id, public_key_b64, …}] }
```

Every sign/verify from the demo UI then uses the sandbox tenant + key,
not the anchor. Each `POST /v1/sign` under a sandbox key is counted
against `SANDBOX_MAX_SIGNS_PER_KEY`; hitting the cap returns 429.

---

## 5. API flow by endpoint

The full machine-readable reference is at `api.raetia.swiss/openapi.json`
(OpenAPI 3.1) with a Swagger UI at `api.raetia.swiss/docs`. A human-
friendly figurative walkthrough with per-step diagrams lives at
`raetia.swiss/how-it-works.html`. Below is the as-built shape for the
endpoints the service exposes; the OpenAPI document is the single source
of truth for request/response schemas and error codes.

### Health

- `GET /health` → `{status:"healthy", db:true}`.

### Tenants

- `POST /v1/tenants` (X-Raetia-Key required)
  - Body: `{display?, lei?, company_ref?: {jurisdiction, company_number}}`
  - 201 → `{tenant_id, display, lei, p_lei, gleif?, opencorporates?}`
  - 400 — `NoAuthority | InvalidLei | AuthorityDisagreement | Gleif(NotFound|NotIssued) | Oc(NotFound|NotActive|InvalidRef)`
  - 409 — `AlreadyExists` (a real tenant already carries that LEI / p_lei)
  - 502 — `Gleif(upstream)` or `Oc(upstream)`

- `GET /v1/tenants` (X-Raetia-Key required)
  - Excludes sandboxes by default.
  - Returns a list of `{tenant_id, display, lei, p_lei, created_at}`.

### Keys

- `POST /v1/keys` (X-Raetia-Key)
  - Body: `{tenant_id, kty="ed25519", purpose="sign"}`
  - 201 → `{key_id, tenant_id, kty, purpose, status, openbao_ref, public_key_b64, version, created_at, cert_pem?, cert_serial_hex?, cert_not_after?}`
  - The three `cert_*` fields are present when OpenBao PKI is live and
    issuance succeeded. Absent when either OpenBao PKI is not yet
    configured (Stage 8A hasn't run on this host) or the tenant has no
    `legal_name` yet — the key is still usable in both cases.

- `GET /v1/keys?tenant_id=…` (X-Raetia-Key)

- `GET /v1/keys/{key_id}` (NO auth, read)
  - 200 → single `KeySummary` with the same shape as a list row,
    including optional `cert_pem` / `cert_serial_hex` /
    `cert_not_after` / `cert_issuer_kind` / `cert_info`. The parsed
    `cert_info` object carries `subject`, `issuer`, `serial_hex`,
    `not_before`, `not_after`, `fingerprint_sha256`, `lei` (when the
    cert carries an ETSI 319 412-1 `organizationIdentifier`).
  - 404 → `{"error":"key <id> not found"}`.

### Trust-chain verification (public)

- `POST /v1/verify-cert-chain` (NO auth)
  - Body: `{cert_pem}`
  - 200 → `{valid, reason?, leaf: CertInspection, ca: CertInspection}` —
    both parsed, so a UI can render subject/issuer/LEI/fingerprint for
    both the leaf and the anchor without a second round-trip.
  - 400 → `{"error":"cert chain verification failed: <reason>"}` for
    cert PEM that does not parse at all. A cert that parses but does
    not chain still returns 200 with `valid: false, reason: "…"`.
  - 503 → `{"error":"Raetia Root CA is not loaded on this instance"}`
    when `state.ca == None`. Matches the degraded path on
    `/.well-known/raetia-ca-root.pem`.
  - 200 → list of `{key_id, tenant_id, kty, purpose, status, openbao_ref, created_at, cert_pem?, cert_serial_hex?, cert_not_after?, cert_issuer_kind?}`.
  - `cert_issuer_kind` is one of `"raetia-root" | "vlei-qvi" | "external"`.

### Signing + provenance

- `POST /v1/sign` (X-Raetia-Key)
  - Body: `{key_id, payload_b64 | payload_json, format?, contexts?, actor?, policy?}`
    - `payload_b64` — byte-exact payload (pre-Track-N shape, still supported).
    - `payload_json` — Track N·N1. The server canonicalises it via RFC 8785
      JCS before signing, so counterparties re-canonicalise and verify
      without matching whitespace, key order, or number formatting. Exactly
      one of `payload_b64` / `payload_json` must be set.
    - `format` — `"raw"` (default, same response as before) or `"ngsi-ld"`
      (requires `payload_json`). On `"ngsi-ld"` the response includes a
      `signed_entity` field carrying the payload wrapped as an NGSI-LD
      entity with a `raetiaSignature` Property attached — ready to POST to
      an NGSI-LD context broker.
    - `contexts` — extra `@context` URLs to include in the NGSI-LD envelope
      (e.g. a FIWARE Smart Data Models context for `Invoice`, `Shipment`,
      `Device`). Only honoured for `format = "ngsi-ld"`.
  - 200 → `{signature_b64, key_id, tenant_id, event: {…}, signed_entity?}`.
    `signed_entity` is present only when `format = "ngsi-ld"`. See
    `docs/ngsi-ld.md` for the envelope shape and the `raetiaSignature`
    Property.

- `GET /ngsi-ld/context/v1` (NO auth, cacheable)
  - 200 → JSON-LD `@context` document defining the core Raetia vocab
    (`raetiaSignature` and its inner Property fields). Served as
    `application/ld+json` with `Cache-Control: public, max-age=86400`.

- `GET /ngsi-ld/context/<model>/v1` (NO auth, cacheable)
  - 200 → Per-scenario extension `@context` (Track N·N2a). `<model>`
    is one of `invoice`, `shipment`, `batch-release`,
    `reinsurance-settlement`. Each layers Raetia-side vocab on top of
    a FIWARE Smart Data Model (or defines the entity type itself,
    where no public SDM exists). Served as `application/ld+json` with
    a one-day cache. Unknown model → `404`.
  - See `docs/ngsi-ld.md` §"Scenario model mappings" for the full
    table of SDM → extension pairings.

- `GET /v1/events?tenant_id=…&from_seq=…&limit=…` (X-Raetia-Key)
  - 200 → list of events (same shape as `event` above).

- `GET /v1/verify?tenant_id=…` (X-Raetia-Key)
  - 200 → `{ok, total_events, last_seq, last_hash_hex, first_bad_seq?, reason?}`

### Verification (public)

- `POST /v1/verify-signature` (NO auth)
  - Body: `{key_id, payload_b64 | payload_json, signature_b64}`
    - `payload_b64` — unchanged.
    - `payload_json` — Track N·N2a. The server JCS-canonicalises it to
      the same bytes `POST /v1/sign` signed when the caller used
      `payload_json` there, so a counterparty verifies a Track-N signed
      entity without reproducing JCS locally. Exactly one of the two
      must be set.
  - 200 → `{valid, reason?, key_id, tenant_id, public_key_b64, tenant_authority: {tenant_id, legal_name, lei, p_lei}}`

### Trust-anchor discovery (public)

- `GET /.well-known/raetia-ca-root.pem` (NO auth, cacheable)
  - 200 → PEM body of the Raetia Root CA.
  - `Content-Type: application/x-pem-file`.
  - `Cache-Control: public, max-age=3600`.
  - `X-Raetia-CA-Fingerprint-SHA256: EE:…` — colon-separated uppercase
    SHA-256 of the CA's DER bytes. Callers that pin the fingerprint can
    skip hashing the body.
  - `ETag: "<fingerprint>"` so conditional GETs are free.
  - 503 → `{"error":"raetia root CA not loaded on this instance"}` if
    the service started without a readable CA file (operator issue;
    not a transient error).
  - Source of truth: the CA at `config.ca_cert_path` (defaults to
    `/opt/raetia-deploy/data/pki/raetia-ca-root.pem`), loaded once at
    startup. Phase C switches to OpenBao's `pki/ca/pem` with the
    on-disk file as fallback; the fingerprint stays the same.

### Demo (feature-gated)

- `POST /v1/demo/sandbox/provision`
  - Headers: `X-Raetia-Key`, `X-Demo-User` (set by Caddy, never client-trusted).
  - Body: `{scenarios: [{id, lei}]}`
  - 200 → `{user, sandboxes: [{scenario_id, tenant_id, key_id, public_key_b64, legal_name, v_lei}]}`

- `POST /v1/demo/sandbox/reset`
  - Headers: `X-Raetia-Key`, `X-Demo-User`.
  - 200 → `{user, cleared_events, tenant_ids}`.

---

## 6. Deployment architecture

### 6.1 VPS layout

```
/opt/raetia-deploy/
├── .env                              # per-host secrets (NEVER in git)
├── .env.example                      # template
├── bootstrap/                        # one-time setup scripts
│   ├── 00_system.sh                  # apt packages, docker, firewall
│   ├── demo-bootstrap.sh             # create demo tenants
│   ├── demo-seed-chain.sh            # pre-seed historical events
│   └── openbao-pki-init.sh           # Stage 8A — PKI engine bootstrap
├── caddy/
│   ├── Caddyfile                     # global; imports sites.d/*.caddy
│   └── sites.d/
│       └── demo.raetia.swiss.caddy   # public sandbox + demo-api proxy (Phase C·P2)
├── compose/
│   └── docker-compose.yml            # 4 services
├── data/                             # persistent host-mounted state
│   ├── caddy/                        # ACME certs
│   ├── caddy-config/
│   ├── caddy-logs/                   # json logs
│   ├── pki/
│   │   ├── raetia-ca-root.pem        # CA cert (0644, publishable)
│   │   └── raetia-ca-root.key.pem    # CA private key (0400, root)
│   └── postgres/                     # DB datadir
├── scripts/
│   ├── ca-init.sh                    # one-time root CA bootstrap
│   ├── openbao-pki-init.sh           # Stage 8A — also listed above
│   └── openbao-service-policy.hcl    # current service policy
├── demo-site/
│   └── index.html                    # single-file SPA served by caddy
└── .previous_digest                  # runtime — set by deploy, read by rollback
```

### 6.2 Containers

| Container | Image | Purpose | Restart policy |
| --- | --- | --- | --- |
| `raetia-service-1` | `ghcr.io/raetia-labs/raetia-service:latest` | axum service | `unless-stopped` |
| `raetia-openbao-1` | `openbao/openbao:latest` | custody (transit + pki) | `unless-stopped`; starts sealed, needs 3-of-5 unseal shares after every restart |
| `raetia-postgres-1` | `postgres:16-alpine` | data store | `unless-stopped`, has healthcheck |
| `raetia-caddy-1` | `caddy:2-alpine` | TLS + reverse proxy + demo static serving | `unless-stopped` |

Only Caddy publishes host ports (80, 443). The other three are only
reachable on the `raetia` bridge network.

### 6.3 Secrets

Four distinct categories of secret in the operator's password manager:

| Category | Rotatable? | Where stored at rest |
| --- | --- | --- |
| OpenBao Shamir unseal shares (5, need 3) | No (recovery) | Password manager only, split across folders |
| OpenBao root token | Yes (rarely) | Password manager only |
| OpenBao service token | Yes (routinely, 72h self-renew) | Password manager + `/opt/raetia-deploy/.env` as `OPENBAO_TOKEN` |
| Raetia Root CA private key | **No** — fingerprint is pinned by pilots | Password manager (backup) + `/opt/raetia-deploy/data/pki/raetia-ca-root.key.pem` on the host |
| Service write key | Yes | `/opt/raetia-deploy/.env` as `RAETIA_WRITE_KEY`; smoke tests use the same value via GitHub secrets. Caddy's `/demo-api/*` proxy also injects this same key under `X-Raetia-Key` — no separate demo key (dropped in the `fix/caddy-use-write-key-direct` PR). |
| OpenCorporates API key | Yes (OC can rotate) | `/opt/raetia-deploy/.env` as `OPENCORPORATES_API_KEY` |

Phase B · O work splits `.env` into `.env.public` (tracked in git) +
`.env.secret` (per-host), so a new VPS is bring-up is a 5-minute
operation instead of 15.

---

## 7. CI/CD pipeline

Trigger: push to `main` on `raetia-service`.

```
check (×2: with + without the `demo` feature)
    + audit (cargo-audit, enforces RustSec with documented ignores)
      │
      ▼
   image (BuildKit, Dockerfile, CARGO_FEATURES=demo default,
          pushed to ghcr.io/raetia-labs/raetia-service:latest + :<sha>)
      │
      ├────────────────┐
      ▼                ▼
    scan (Trivy)     sign (cosign keyless via GitHub OIDC,
                           Rekor transparency log)
      │                │
      └──────┬─────────┘
             ▼
          deploy (ssh + docker image rm --force +
                        docker compose pull --policy always +
                        up -d --force-recreate service +
                        up -d --remove-orphans +
                        cosign verify {certificate-identity-regexp,
                                       certificate-oidc-issuer} → HARD FAIL)
             │
             ▼
          smoke (6 HTTP steps against the live service)
             │
             ├─▶ cli-smoke (builds raetiactl in CI, read-only subset)
             ├─▶ db-tamper-smoke (ssh + psql, tier-2 chain correctness)
             └─▶ demo-smoke (HTTP of demo.raetia.swiss, 4 steps)

           if any smoke step fails:
             rollback (ssh, retag previous digest as :latest, up -d service)
```

Separately, `raetia-deploy` has its own two workflows:

- `deploy.yml` — SSHes into the VPS and does `git pull + docker
  compose pull --policy always + up -d --force-recreate service +
  up -d`. Triggered by any push to `main`.
- `lint.yml` — shellcheck + docker compose config validate.

---

## 8. Threat model (summary)

The signed artifact is the truth. Counterparty verification needs only
the signer's Ed25519 public key.

| Threat | Mitigation |
| --- | --- |
| Service compromise → attacker issues fake signatures | OpenBao service token has narrowest-possible transit scope; signing requires the service's token which is rotatable without downtime |
| OpenBao compromise → attacker issues real signatures | Root-cause breach. Unseal shares split across folders, root token is rarely used, service token has narrow scope. Phase C moves custody to HSM. |
| CA compromise → attacker issues certs that chain to Raetia Root CA | On-disk file is `0400 root:root` + backed up in password manager; Stage 8A moved the active CA into OpenBao PKI, filesystem copy becomes reference. |
| Pilot verifier accepts a MITM-swapped cert | Pilots pin our SHA-256 fingerprint. Phase B·E3 adds GLEIF vLEI as an additional trust anchor (cross-sign strategy). |
| Attacker tampers with the DB to rewrite history | Hash chain detects it on the next `GET /v1/verify`; `db-tamper-smoke` job runs every deploy and would fail CI if the detection breaks. |
| Chain forking under concurrent sign (two signers see the same prev_hash) | DB transaction + the `INSERT events` uses `RETURNING seq` so the chain extension is serialised at the storage layer. |
| Supply-chain attack on the image | Trivy scan on every build + cosign keyless signing + Sigstore Rekor transparency log + hard-fail cosign verify on the VPS before `docker up -d`. |
| Demo page JS reads the service write key | The key never reaches the browser — Caddy injects it in the `handle_path /demo-api/*` block. |
| Spoofed `X-Demo-User` from the browser | Caddy strips any client-supplied `X-Demo-User` before injecting its own from the authenticated basic-auth principal. |

---

## 9. Phase roadmap (concise)

- **Phase A** — PoC. Done.
- **Phase B · E1a** — self-operated CA + tenant X.509 certs (ETSI
  subject). **Complete.** Stages 1, 2A, 2B, 2C, 3A, 3B, 4 shipped.
  Task #8 closed with `scripts/smoke.sh` steps 10–11 (positive +
  negative chain verify, input hygiene) and
  [`eidas/pki.md`](./eidas/pki.md) (regulator-facing design doc).
  One known gap tracked as Stage 5: `organizationIdentifier=LEIXG-<lei>`
  RDN is populated on public-tenant leaves but not on sandbox leaves,
  because sandbox provisioning doesn't thread `TenantCsrIdentity.lei`
  through to issuance. Not a blocker for the demo narrative, documented
  openly in `eidas/pki.md §7`.
- **Phase B · E2** — RFC 3161 qualified timestamps from a QTSP (Swisscom
  Trust Services likely). Each sign event gets a TSA token; signatures
  become LTV-ready.
- **Phase B · E3** — vLEI integration via a GLEIF Qualified vLEI
  Issuer partnership. Tenants can be bound to a vLEI credential;
  `TrustAnchors` gains the GLEIF vLEI root.
- **Phase B · E4** — SD-JWT VC emitter (W3C VC 2.0 compatible). The
  signed document can be issued as a selective-disclosure verifiable
  credential.
- **Phase B · E5** — OIDC4VCI / OIDC4VP endpoints. Raetia becomes a
  credential issuer / presenter that FIWARE DSC and EUDI Wallet
  reference implementations can consume.
- **Phase B · N1–N3** — NGSI-LD alignment for FIWARE DSC contribution:
  N1 adds an `envelope: "ngsi-ld"` option to `POST /v1/sign`, JCS-
  canonicalising an NGSI-LD entity shell before signing. N2 aligns
  the four demo scenarios with Smart Data Models (or proposes new
  ones via the FIWARE SDM program) and publishes `@context` docs at
  `raetia.swiss/contexts/`. N3 runs **SEAMWARE/coraine** (a 967 KiB
  C-based NGSI-LD Context Broker, full ETSI GS CIM 009 v1.9.1) as a
  compose sidecar + a thin raetia-ngsild-adapter that
  publishes/subscribes with signature verification. Parallel to
  Track E; does not block Phase B · E1a.
- **Phase B · O** — ops hardening. First wave shipped (tasks #9–#13):
  smoke-bootstrap LEI alignment, `smoke.sh` HTTP status/body capture,
  openbao-renewal check (6h cron + GitHub failure email),
  `ensure_transit_mounted` retry-with-backoff on sealed vault +
  compose digest pin (Level 1 of the three-level sealed-vault defence),
  and rollback-workflow health check. Still open: `.env` split,
  declarative demo state, one-command bring-up, Terraform / Ansible,
  tenant DELETE endpoint, scoped service tokens, OpenBao Level 2
  (automated unseal via 1Password service account — hold until
  needed), OpenBao Level 3 (Swiss KMS auto-unseal — Phase C timing).
- **Phase C** — Qualified Trust Service. Either QVI or QTSP partner
  for QES-level signatures. Apply for QEL (Qualified Electronic
  Ledger) qualification.
- **Phase D** — Full QTSP (only if pilots prove the business model).
  Common Criteria audit, insurance, supervisory body registration
  under ZertES + eIDAS 2.
