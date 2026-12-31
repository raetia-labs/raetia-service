# Build log — Raetia Phase A → Phase B·E1a

> Chronological record of what shipped, roughly session by session.
> Each entry carries three layers:
> **What** we built, **how** we built it (commands + git), and
> **lessons** / gotchas worth not forgetting. The goal is: a person
> handed the repo six months from now can see the moves we made and
> reproduce them.

Repos involved throughout:

```
~/Documents/Claude/Projects/GLIEF-ADFINIS/
├── raetia-service/        # Rust workspace, service + raetiactl + common
└── raetia-deploy/         # docker-compose, Caddy, bootstrap scripts, demo-site
```

VPS layout (hostname `ov-13292c`, IP `200.234.77.205`):

```
/opt/raetia-deploy/        # a git clone of raetia-deploy, updated by deploy.yml
├── compose/docker-compose.yml
├── .env                   # per-host secrets, NEVER in git
├── caddy/…                # mounted into caddy container
├── data/…                 # persistent data (DB, OpenBao raft, PKI, caddy certs)
└── demo-site/             # mounted into caddy as /srv/demo-site
```

---

## Context (what we're building)

Raetia is a Swiss trust-infrastructure platform. Core primitive: a
cryptographically signed, legal-entity-bound business document
(invoice, GMP batch cert, custody record, reinsurance settlement)
that any counterparty can verify independently using only the signer's
public key, with no call back to Raetia.

Phase A = PoC. Phase B = pilot-ready + eIDAS 2 alignment.

---

## Phase A — service PoC

### Stage A.0 — scaffold

**What:** Rust workspace with three crates, Postgres schema, OpenBao
custody, Caddy ingress.

**How:**

```bash
cargo new --lib crates/common --name raetia-common
cargo new --bin crates/service --name raetia-service
cargo new --bin crates/cli --name raetiactl
# then hand-write the workspace Cargo.toml + the service's axum scaffold
```

VPS first-boot bootstrap:

```bash
# fresh Ubuntu 24.04 VPS; raetia-deploy/bootstrap/00_system.sh handles
# apt + docker + firewall + raetia user + /opt/raetia-deploy clone
ssh root@200.234.77.205
curl -fsSL https://raw.githubusercontent.com/raetia-labs/raetia-deploy/main/bootstrap/00_system.sh | bash
```

OpenBao one-time init (as root inside the container):

```bash
cd /opt/raetia-deploy
docker compose -f compose/docker-compose.yml --env-file .env exec openbao \
  bao operator init -key-shares=5 -key-threshold=3
# ⇒ prints 5 unseal keys + root token. These were saved to the password
#   manager in SEPARATE entries, each in a different vault folder.
```

Unseal after every container restart (3 of 5 shares):

```bash
docker compose -f compose/docker-compose.yml --env-file .env exec openbao bao operator unseal  # share 1
docker compose -f compose/docker-compose.yml --env-file .env exec openbao bao operator unseal  # share 2
docker compose -f compose/docker-compose.yml --env-file .env exec openbao bao operator unseal  # share 3
```

Scoped service token (policy restricts to `transit/*/tenant-*`):

```bash
# log in as root
docker compose … exec openbao bao login -no-print
# apply the service policy
docker compose … exec -T openbao bao policy write raetia-service - < scripts/openbao-service-policy.hcl
# mint a 72h periodic token
docker compose … exec openbao bao token create -policy=raetia-service -period=72h -display-name=raetia-service
# → copy the token value into /opt/raetia-deploy/.env as OPENBAO_TOKEN
```

**Lesson:** never leak the token prefix beyond the first 4 chars in any
log line, and NEVER paste the token value into chat / PRs / commit
messages. See the incident in §"Token leak recovery drill" below.

---

### Stage A.1 — tenants + GLEIF binding

**What:** `POST /v1/tenants` with live GLEIF validation.

**How:** migration 0001 ships `tenants`, `keys`, `events`, `delegations`
tables. Smoke-tested against Novartis's real LEI `5493007HIVTX6SY6XD66`:

```bash
curl -s -X POST https://api.raetia.swiss/v1/tenants \
  -H "X-Raetia-Key: $RAETIA_WRITE_KEY" \
  -H "Content-Type: application/json" \
  -d '{"display":"Novartis Pilot","lei":"5493007HIVTX6SY6XD66"}'
```

GLEIF returned `registration_status: ISSUED`, service persisted with
`legal_name: "NOVARTIS AG"`.

**Git:** `feat(tenants): create with GLEIF live validation`.

---

### Stage A.2 — keys + signing

**What:** Ed25519 keys in OpenBao transit, hash-chained events.

**How:** `POST /v1/keys` calls `openbao.create_ed25519(tenant-<uuid>-key-<uuid>)`;
`POST /v1/sign` signs via transit then INSERTs an event with
`hash = sha256(prev_hash || canonical_json(event_body))`.

End-to-end smoke:

```bash
# 1. Create a key under a known tenant
curl -s -X POST https://api.raetia.swiss/v1/keys \
  -H "X-Raetia-Key: $RAETIA_WRITE_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"<tenant-uuid>"}'

# 2. Sign
echo -n '{"invoice":"INV-001","amount_chf":12500}' | base64 -w0  # payload
curl -s -X POST https://api.raetia.swiss/v1/sign \
  -H "X-Raetia-Key: $RAETIA_WRITE_KEY" \
  -H "Content-Type: application/json" \
  -d '{"key_id":"<key-uuid>","payload_b64":"<b64>","actor":"user:treasury"}'

# 3. Counterparty replays verify offline (no API key!)
curl -s -X POST https://api.raetia.swiss/v1/verify-signature \
  -H "Content-Type: application/json" \
  -d '{"key_id":"<key-uuid>","payload_b64":"<b64>","signature_b64":"<sig>"}'
```

**Git:** `feat(keys): Ed25519 under OpenBao transit`, `feat(sign):
hash-chained provenance events`, `feat(verify-signature): unauth
counterparty endpoint`.

---

### Stage A.3 — raetiactl CLI

**What:** thin HTTP wrapper covering every endpoint with table + JSON
output.

**How:** clap-derive command tree, reqwest for HTTP, comfy-table for
rendering. Config at `~/.raetiactl/config.toml`:

```bash
# install locally
cargo build --release -p raetiactl
sudo cp target/release/raetiactl /usr/local/bin/

# configure
raetiactl config init --url https://api.raetia.swiss --write-key "$RAETIA_WRITE_KEY"
raetiactl config show   # write key masked in output

# full demo flow
raetiactl health
raetiactl lei lookup 5493007HIVTX6SY6XD66
raetiactl tenant create --display "Novartis Pilot" --lei 5493007HIVTX6SY6XD66
raetiactl key create --tenant <tenant-id>
echo '{"invoice":"INV-001"}' > invoice.json
raetiactl sign --key <key-id> --payload-file invoice.json \
  --actor user:chandra --policy treasury-v1 --sig-out invoice.sig
raetiactl verify --key <key-id> --payload-file invoice.json --sig-file invoice.sig
raetiactl events verify-chain --tenant <tenant-id>
```

**Git:** `feat(cli): add raetiactl`.

---

### Stage A.4 — CI/CD + supply-chain hardening

**What:** eight-job GitHub Actions pipeline on `main` push: check →
audit → image → scan + sign → deploy → smoke → cli-smoke. Rollback job
gated on smoke failure. All container images are keyless-signed with
Sigstore cosign and logged to the Rekor transparency log; the VPS
cosign-verifies before `docker up`.

**How:**

- `.github/workflows/ci.yml` on `raetia-service`:

  ```
  check     — cargo check + test (×2: without and with the `demo` feature)
  audit     — cargo-audit with documented ignore list in SECURITY-ADVISORIES.md
  image     — BuildKit, GHA cache, push to ghcr.io/raetia-labs/raetia-service:latest
  scan      — Trivy fails on CRITICAL/HIGH not in .trivyignore
  sign      — cosign keyless via GitHub OIDC, Rekor-logged
  deploy    — appleboy/ssh-action; the inline script:
                docker image rm --force ghcr.io/raetia-labs/raetia-service:latest 2>/dev/null || true
                docker compose pull --policy always
                cosign verify ghcr.io/raetia-labs/raetia-service:latest \
                  --certificate-identity-regexp "^https://github.com/raetia-labs/raetia-service" \
                  --certificate-oidc-issuer https://token.actions.githubusercontent.com  # HARD-FAIL
                docker compose up -d --force-recreate service
                docker compose up -d --remove-orphans
  smoke     — scripts/smoke.sh runs 6 HTTP checks from the GHA runner
  cli-smoke — builds raetiactl in CI, read-only subset vs sentinel
  rollback  — only runs on smoke failure; retags previous digest, up -d service
  ```

- Sentinel tenant for the smoke test (one-time on laptop):

  ```bash
  cd ~/Documents/Claude/Projects/GLIEF-ADFINIS/raetia-service
  SMOKE_SENTINEL_LEI=254900OPPU84GM83MG36 \
  SMOKE_SENTINEL_DISPLAY=ci-smoke-sentinel \
    bash scripts/smoke-bootstrap.sh
  # → prints tenant_id + key_id. These go into GitHub repo secrets:
  #     SMOKE_TENANT_ID, SMOKE_KEY_ID, SMOKE_WRITE_KEY
  ```

- cosign v2.4.1 on the VPS (installed by `bootstrap/00_system.sh`):

  ```bash
  curl -fsSL "https://github.com/sigstore/cosign/releases/download/v2.4.1/cosign-linux-amd64" \
    -o /usr/local/bin/cosign
  chmod +x /usr/local/bin/cosign
  cosign version
  ```

**Git:** `ci: build + scan + cosign-sign + deploy + smoke`, `ci: cosign
verify hard-fail on VPS before docker up`, `ci(smoke): six end-to-end
checks via scripts/smoke.sh`.

**Lesson:** smoke-test failures that caused a rollback were almost
always due to env-var drift inside the compose container (see "stale
env trap" in §"Ops recovery drills").

---

### Stage A.5 — Dependabot discipline

**What:** weekly PRs on Monday 06:00 Europe/Zurich for cargo + github-
actions + docker + docker-compose.

**How:** `.github/dependabot.yml` in both repos. Example PR triage:

```bash
# merge the safe stuff
gh pr merge <PR> --squash   # actions/*, docker/*

# defer the Rust major bumps (keep reopening weekly):
gh pr comment <PR> --body "defer: post-demo"
gh pr close <PR>
```

Postgres, OpenBao and Caddy have major-version bumps explicitly
ignored in `raetia-deploy/.github/dependabot.yml` — those are
planned maintenance operations, not weekly PRs (seriously, a Postgres
16 → 19 bump would break the data directory).

**Git:** `ci(dependabot): weekly cadence, Europe/Zurich`, `ci(dependabot):
ignore major bumps for postgres, openbao, caddy`.

---

## Phase B — pilot-ready + eIDAS alignment

### Session · Sandbox tenants (task #1)

**What:** every basic-auth viewer on the demo gets their own
isolated sandbox tenants per scenario, so concurrent viewers don't
see each other's sign events.

**How:**

1. Migration `0002_sandbox_and_legal_name.sql`:

   ```sql
   ALTER TABLE tenants
       ADD COLUMN is_sandbox     BOOLEAN NOT NULL DEFAULT FALSE,
       ADD COLUMN sandbox_owner  TEXT,
       ADD COLUMN legal_name     TEXT NOT NULL DEFAULT '';
   ALTER TABLE tenants ADD CONSTRAINT tenants_sandbox_owner_consistency
       CHECK ((is_sandbox = TRUE AND sandbox_owner IS NOT NULL)
           OR (is_sandbox = FALSE AND sandbox_owner IS NULL));
   CREATE UNIQUE INDEX uq_tenants_vlei_real  ON tenants (v_lei)
       WHERE v_lei IS NOT NULL AND is_sandbox = FALSE;
   CREATE UNIQUE INDEX uq_tenants_sandbox_owner_vlei ON tenants (sandbox_owner, v_lei)
       WHERE is_sandbox = TRUE AND v_lei IS NOT NULL;
   ```

2. New routes `routes/demo.rs` gated by `#[cfg(feature = "demo")]`.
3. Caddy: multi-user `basic_auth`; `request_header -X-Demo-User`
   strips any client-supplied header; `header_up X-Demo-User
   {http.auth.user.id}` injects the authenticated principal upstream.

Deploy steps on the VPS (same pattern we use everywhere):

```bash
# on the VPS
ssh raetia@ov-13292c
cd /opt/raetia-deploy
git stash push caddy/sites.d/demo.raetia.swiss.caddy -m "vps bcrypt hash"
git pull origin main
git stash pop
# (resolve merge: keep the new multi-user block + your bcrypt hash)
docker compose -f compose/docker-compose.yml --env-file .env exec caddy caddy validate --config /etc/caddy/Caddyfile
docker compose -f compose/docker-compose.yml --env-file .env exec caddy caddy reload --config /etc/caddy/Caddyfile
```

**Git:** `feat(sandbox): per-user sandbox tenants (feature-gated)`,
`feat(demo): per-user sandbox tenants + reset + public-anchor viewer`.

**Lesson:** the Caddyfile holds per-host secret (the bcrypt hash of
each basic-auth user). Git stash / pull / pop dance is the recurring
workaround. Phase B · O will move the hash into an env var so the
dance stops.

---

### Session · API-call inspector (task #4)

**What:** right-side slide-out drawer, toggles with `?` or the `</>
API` button in the top bar. Every `api()` call auto-logs with
pretty-printed request + response bodies and (for sign / verify /
chain endpoints) a chip row of cryptographic highlights.

**How:** pure frontend; wraps the existing `api()` helper, no backend
change. Local persistence via `sessionStorage`. The single
`index.html` is served out of `/srv/demo-site` inside the Caddy
container, mount-sourced from the repo-committed `demo-site/`.

Push (raetia-deploy repo):

```bash
cd ~/Documents/Claude/Projects/GLIEF-ADFINIS/raetia-deploy
git add demo-site/index.html
git commit -m "feat(demo): toggleable API-call inspector sidebar"
git push origin main
# deploy.yml auto-pulls on VPS within ~15s. No reload needed for
# demo-site/ changes — Caddy file_server reads live from disk.
# Hard-refresh the browser to blow the HTML cache.
```

**Git:** `feat(demo): toggleable API-call inspector sidebar`,
`feat(demo): inspector highlights + always-visible payloads`.

---

### Session · 4 scenarios + GLEIF + counterparty modal

**What:** four demo scenarios (treasury payment, GMP batch release,
supply-chain custody, insurance claim), GLEIF modal with real LEI
records, counterparty-receiver modal walking through a 4-step
verification.

**How:**

1. Pre-provisioned four demo tenants on the live API with real LEIs
   (fetched from `api.gleif.org`):
   ```bash
   # bootstrap script on the laptop
   export RAETIA_URL=https://api.raetia.swiss
   export RAETIA_WRITE_KEY='<from password manager>'
   bash raetia-deploy/bootstrap/demo-bootstrap.sh
   bash raetia-deploy/bootstrap/demo-seed-chain.sh  # ~15 historical events
   ```

2. `demo-site/index.html` discovers tenants by LEI (stable) rather
   than display name, so a bootstrap reusing an existing tenant with
   a different display still works.

**Git:** `feat(demo): demo.raetia.swiss — 4 scenarios, GLEIF modal,
counterparty-verification modal, seeded provenance`.

**Lesson:** the `AuthorityDisagreement` error on tenant create is a
gift — it caught a case where OC's "Zurich Insurance Group AG"
differed from GLEIF's `ZURICH INSURANCE GROUP AG` by punctuation. The
`normalise_name()` helper now strips common corporate suffixes +
whitespace + punctuation + uppercases, and the match passes.

---

### Session · PKI Stage 1 — verification side (task #2)

**What:** a verification-only PKI module. Loads the Raetia Root CA
from disk, exposes `TrustAnchors` registry + `verify_tenant_cert()`.
Nothing issues certs yet.

**How:**

1. One-time CA bootstrap on the VPS:
   ```bash
   # first ran manually; ca-init.sh was committed later as the
   # canonical path. Uses openssl, no Rust deps.
   sudo mkdir -p /opt/raetia-deploy/data/pki
   sudo chmod 0750 /opt/raetia-deploy/data/pki
   sudo openssl genpkey -algorithm ed25519 \
     -out /opt/raetia-deploy/data/pki/raetia-ca-root.key.pem
   sudo chmod 0400 /opt/raetia-deploy/data/pki/raetia-ca-root.key.pem
   sudo openssl req -x509 -new \
     -key /opt/raetia-deploy/data/pki/raetia-ca-root.key.pem \
     -out /opt/raetia-deploy/data/pki/raetia-ca-root.pem \
     -days 3650 \
     -subj "/C=CH/O=Raetia Labs AG/CN=Raetia Root CA" \
     -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
     -addext "keyUsage=critical,keyCertSign,cRLSign" \
     -addext "subjectKeyIdentifier=hash"
   sudo chmod 0644 /opt/raetia-deploy/data/pki/raetia-ca-root.pem
   ```

2. Back up the CA private key off the VPS:
   ```bash
   # on the VPS
   sudo cp /opt/raetia-deploy/data/pki/raetia-ca-root.key.pem \
           ~/raetia-ca-root.key.pem.backup
   sudo chown raetia:raetia ~/raetia-ca-root.*.backup
   chmod 0400 ~/raetia-ca-root.key.pem.backup

   # on the Mac
   scp -i Chandra-MacBookAir raetia@200.234.77.205:~/raetia-ca-root.*.backup .
   # → store raetia-ca-root.key.pem.backup into the password manager as a
   #   Secure Note, labelled "Raetia Root CA private key · DO NOT ROTATE"

   # on the Mac — shred the local copy
   rm raetia-ca-root.key.pem.backup

   # on the VPS — shred the backup
   shred -u ~/raetia-ca-root.key.pem.backup
   rm -f ~/raetia-ca-root.pem.backup
   ```

3. Migration `0003_tenant_pki.sql` adds nullable `cert_der`,
   `cert_pem`, `cert_serial_hex`, `cert_not_before`, `cert_not_after`,
   `cert_issuer_kind` columns to `keys`, with a soft `CHECK` on the
   issuer kind.

4. `crates/service/src/pki.rs` — load the CA at startup, parse via
   `x509-parser`, expose `fingerprint_sha256()` with colon-separated
   uppercase hex, pluggable `TrustAnchors` registry.

Current fingerprint:
```
SHA-256: E5:EC:14:29:7C:6E:8F:1B:E5:13:F8:C5:9A:C3:EC:23:5F:F1:E5:4F:25:9F:1F:14:94:72:5F:EB:B8:7B:95:88
```

**Git:** `feat(pki): Phase B·E1a Stage 1 — trust anchor + cert
verification`, `feat(ops): Raetia Root CA bootstrap script`.

---

### Session · ops recovery drills (unplanned — but worth logging)

Two production incidents hit during Phase B. Both now have fixes
checked in so they can't recur.

#### Incident 1 · Stale `:latest` image cached locally on the VPS

Symptom: `docker compose -f compose/docker-compose.yml --env-file .env
logs --tail=100 service` showed a restart loop with:

```
Error: migration 2 was previously applied but is missing in the resolved migrations
```

Diagnosis: the running container had the image from *before* migration
0002 was added. `docker compose pull` had silently reused the locally
cached image tag without hitting ghcr.io.

Recovery:
```bash
# on the VPS
docker pull ghcr.io/raetia-labs/raetia-service:latest
docker inspect ghcr.io/raetia-labs/raetia-service:latest --format='{{.Id}}'
# → different sha; the cached :latest was stale.

cd /opt/raetia-deploy
docker compose -f compose/docker-compose.yml --env-file .env up -d --force-recreate service
```

Permanent fix pushed to `raetia-deploy/.github/workflows/deploy.yml`:

```
docker image rm --force ghcr.io/raetia-labs/raetia-service:latest 2>/dev/null || true
docker compose pull --policy always
```

**Git:** `fix(deploy): force fresh image pull, prevent stale :latest cache drift`.

#### Incident 2 · Stale env in long-running container

Symptom: `OPENBAO_TOKEN` rotated in `.env`; service came back up but
kept getting 403 Permission Denied on `transit/sign/tenant-*`. Service's
in-container env still had the OLD token because `docker compose
restart` reuses the existing container's resolved env block.

Diagnosis:
```bash
docker inspect $(docker compose -f compose/docker-compose.yml --env-file .env ps -q service) \
  --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -i openbao
# → prints the old token prefix
```

Recovery:
```bash
docker compose -f compose/docker-compose.yml --env-file .env rm -sf service
docker compose -f compose/docker-compose.yml --env-file .env up -d service
# force-recreated → fresh env from .env
```

Permanent fix in `deploy.yml` — scoped `--force-recreate service` on
every deploy:

```
docker compose -f compose/docker-compose.yml --env-file .env up -d --remove-orphans --force-recreate service
docker compose -f compose/docker-compose.yml --env-file .env up -d --remove-orphans
```

**Git:** `fix(deploy): force-recreate service on env change`.

#### Incident 3 · Token leak recovery drill

While mint-ing a replacement token, the full token value was pasted
into chat as part of a diagnostic output block. Standard response:

```bash
# on the VPS — revoke by accessor (token value never typed again)
docker compose … exec openbao bao token revoke -accessor <accessor-from-same-output>

# mint a replacement, ONLY look at the new token value in the terminal,
# do not paste it anywhere
docker compose … exec openbao bao token create -policy=raetia-service -period=72h -display-name=raetia-service

# write the new token to .env on VPS (nano / vi, do not echo)
nano /opt/raetia-deploy/.env

# force-recreate the service so it picks up the new env
cd /opt/raetia-deploy
docker compose -f compose/docker-compose.yml --env-file .env rm -sf service
docker compose -f compose/docker-compose.yml --env-file .env up -d service

# sanity — the fresh container has the new token
docker inspect $(docker compose … ps -q service) \
  --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -i openbao
```

**Lesson:** always `bao token lookup -accessor <accessor>` instead of
`bao token lookup <token>` when diagnosing. The accessor is safe to
share; the token value is not.

---

### Session · OpenCorporates integration

**What:** OC approved the FIWARE Foundation API key. Wired the dormant
OC path so SMEs without an LEI can also onboard.

**How:**

1. Paste the OC token into `.env` on the VPS (NOT the placeholder):
   ```bash
   # on the VPS
   nano /opt/raetia-deploy/.env
   # set OPENCORPORATES_API_KEY=xxx-real-token-xxx
   ```

2. OC is slow — bump the global request timeout so we don't 408 the
   tenant create:
   ```bash
   echo "REQUEST_TIMEOUT_SECS=30" >> /opt/raetia-deploy/.env
   ```

3. Force-recreate service to pick up new env (don't `restart`):
   ```bash
   cd /opt/raetia-deploy
   docker compose -f compose/docker-compose.yml --env-file .env up -d --force-recreate service
   ```

4. Test — Novartis AG lives at `ch/372098` in OC (not the CHE UID):
   ```bash
   curl -s -w '\nHTTP %{http_code}\n' -X POST https://api.raetia.swiss/v1/tenants \
     -H "X-Raetia-Key: $RAETIA_WRITE_KEY" \
     -H "Content-Type: application/json" \
     -d '{
       "display":"OC-smoke-test",
       "company_ref":{"jurisdiction":"ch","company_number":"372098"}
     }'
   # → 201 with opencorporates block populated, p_lei=plei:ch:372098
   ```

5. Clean up the smoke tenant:
   ```bash
   # inside postgres container
   set -a
   . <(grep -E '^(POSTGRES_USER|POSTGRES_DB)=' /opt/raetia-deploy/.env)
   set +a
   docker compose … exec postgres \
     psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
     -c "DELETE FROM tenants WHERE display = 'OC-smoke-test';"
   ```

6. Add `OPENCORPORATES_API_KEY` to GitHub org secrets so future CI
   runs that exercise OC don't need VPS access.

**Git:** nothing on the service repo (plumbing already coded, this
session was just env + ops).

**Lesson:** OC's jurisdiction codes and company numbers are not the
same as Swiss federal UIDs. Novartis's CHE number is
`CHE-104.952.129`, but on OC it is `ch/372098`. Always search OC first.

---

### Session · test discipline

**What:** three layers of testing on top of the existing live-service
smoke.

**How:**

1. Unit tests — `cargo test --workspace`, both with and without the
   `demo` feature:
   - `routes/tenants::validate_lei` + `normalise_name`
   - `routes/demo::demo_user` (XSS-ish, overlong, slashes)
   - `routes/sign::sha256` + `canonical_event` + chain-link invariant
   - `openbao::key_name` (deterministic + OpenBao-policy-glob prefix)

   Wired into CI as a second `test` step gated on the `demo` feature so
   both build flavors are exercised.

2. Smoke tier-1 (`scripts/smoke.sh`) grew steps 7 and 8:
   - sandbox provision → sign → reset → events=0 (graceful skip on
     core-only builds without `demo` feature)
   - OC path with `company_ref=ch/372098` (tolerant of "already
     exists" on re-run)

3. Smoke tier-2 (`scripts/db-tamper-smoke.sh` + new CI job `db-tamper-
   smoke`):
   - SSHes to the VPS
   - picks a non-bootstrap event for the sentinel tenant
   - captures the original `actor` value
   - `trap restore_row EXIT` registers the rollback BEFORE tampering
   - UPDATE flips the `actor` column to a marker
   - calls `GET /v1/verify?tenant_id=…`
   - asserts `ok=false` + `first_bad_seq == tampered_seq`
   - explicit restore + re-verify → asserts `ok=true` again

   Verify locally before pushing:
   ```bash
   # pretend-run from the laptop against the VPS
   SMOKE_URL=https://api.raetia.swiss \
   SMOKE_WRITE_KEY="$RAETIA_WRITE_KEY" \
   SMOKE_TENANT_ID='<sentinel-uuid>' \
   SMOKE_KEY_ID='<sentinel-key-uuid>' \
     bash scripts/smoke.sh
   ```

4. Demo smoke (`scripts/demo-smoke.sh` + new CI job `demo-smoke`):
   - `GET /` without credentials → expect 401
   - `GET /` with credentials → expect 200 and CSP + X-Robots-Tag +
     HSTS + X-Frame-Options headers present
   - `GET /demo-api/health` with credentials → expect 200 proxied
     through
   - `POST /demo-api/v1/demo/sandbox/provision` with credentials →
     expect a sandbox back, and `.user` equal to the basic-auth
     principal (proves Caddy's `X-Demo-User` injection is intact)

   Needs a dedicated CI basic-auth user. Prep steps:
   ```bash
   # on your Mac
   docker run --rm caddy:2-alpine caddy hash-password --plaintext 'LONG-RANDOM-CI-PASSWORD'
   # → copy the $2a$14$… bcrypt hash

   # on the VPS — add to the basic_auth { } block
   nano /opt/raetia-deploy/caddy/sites.d/demo.raetia.swiss.caddy
   # append:  ci-smoke $2a$14$…

   docker compose -f compose/docker-compose.yml --env-file .env exec caddy caddy reload --config /etc/caddy/Caddyfile

   # on GitHub — raetia-service repo → Settings → Secrets → Actions
   #   DEMO_BASIC_AUTH_USER = ci-smoke
   #   DEMO_BASIC_AUTH_PASS = the plaintext password
   ```

**Git:** `test: unit tests for pure helpers (tenants, demo, sign,
openbao)`, `test(smoke): sandbox flow + OC lookup — tier-1 http-only`,
`test(smoke): tier-2 db-tamper detection on VPS`, `test(demo-smoke):
tier-A HTTP smoke of demo.raetia.swiss`.

---

### Session · PKI Stage 2A — OpenBao PKI engine import

**What:** enable OpenBao's PKI secrets engine, import our existing
Raetia Root CA (fingerprint preserved), write a `tenant-signer` role.

**How:**

1. Script `raetia-deploy/scripts/openbao-pki-init.sh` + updated
   `openbao-service-policy.hcl`:

   ```bash
   # on the Mac
   cd ~/Documents/Claude/Projects/GLIEF-ADFINIS/raetia-deploy
   git add scripts/openbao-pki-init.sh scripts/openbao-service-policy.hcl
   git commit -m "feat(ops): Phase B·E1a Stage 2 — OpenBao PKI engine bootstrap"
   git push origin main

   # on the VPS (deploy workflow has pulled by now)
   ssh raetia@ov-13292c
   cd /opt/raetia-deploy

   # 1. log in as root
   docker compose -f compose/docker-compose.yml --env-file .env exec openbao bao login -no-print

   # 2. apply the updated service policy (adds pki capabilities)
   docker compose -f compose/docker-compose.yml --env-file .env exec -T openbao \
     bao policy write raetia-service - < scripts/openbao-service-policy.hcl

   # 3. run the PKI init — needs sudo because the CA key is 0400 root
   sudo bash scripts/openbao-pki-init.sh

   # 4. sanity check: imported CA fingerprint == on-disk fingerprint
   docker compose … exec openbao bao read -field=certificate pki/cert/ca \
     | openssl x509 -noout -fingerprint -sha256

   # 5. sanity check: role exists
   docker compose … exec openbao bao list pki/roles
   # → tenant-signer
   ```

2. The imported CA cert preserves the fingerprint we gave pilots:
   `E5:EC:14:29:7C:6E:8F:1B:E5:13:F8:C5:9A:C3:EC:23:5F:F1:E5:4F:25:9F:1F:14:94:72:5F:EB:B8:7B:95:88`.

**Git:** `feat(ops): Phase B·E1a Stage 2 — OpenBao PKI engine bootstrap`.

**Lesson:** the service's policy needs `pki/sign/tenant-signer` +
`pki/cert/ca` + `pki/ca/pem` capabilities. Add them BEFORE the Rust
side starts calling these endpoints, so you can ship Stage 2B without
a policy swap mid-deploy.

---

### Session · PKI Stage 2B — Rust CSR primitives

**What:** build + sign a PKCS#10 CSR in Rust using the tenant's
Ed25519 private key that lives in OpenBao transit. Submit the signed
CSR to OpenBao PKI's `/pki/sign/tenant-signer` for the Raetia Root CA
to sign. Return the cert PEM.

**How:**

1. New workspace deps:
   ```toml
   x509-cert = { version = "0.2", features = ["std", "pem", "builder"] }
   const-oid = { version = "0.9", features = ["db"] }
   spki      = "0.7"
   der       = { version = "0.7", features = ["std", "pem"] }
   ```

2. New functions in `crates/service/src/pki.rs`:
   - `build_tenant_tbs(identity) → Vec<u8>` constructs the
     `CertificationRequestInfo` DER. Subject follows ETSI EN 319 412-1:
     `CN=<legal_name>, O=<legal_name>, C=<country>,
      organizationIdentifier=LEIXG-<lei>`. SubjectPublicKeyInfo carries
     the Ed25519 public key.
   - `assemble_tenant_csr(tbs_der, signature_bytes) → String` stitches
     the TBS + signature into a PEM CSR.

3. New method in `crates/service/src/openbao.rs`:
   - `pki_sign_csr(csr_pem, common_name) → cert_pem` POSTs to
     `/v1/pki/sign/tenant-signer` with `X-Vault-Token` header (uses a
     parallel reqwest client because vaultrs 0.7 doesn't expose a
     typed helper for the pki mount).

4. 5 new unit tests under `pki::csr_tests` (TBS encoding, determinism,
   LEI presence/absence, PEM round-trip).

Push + two rounds of CI feedback:

```bash
# first push
git add Cargo.toml crates/service/Cargo.toml crates/service/src/pki.rs crates/service/src/openbao.rs
git commit -m "feat(pki): Phase B·E1a Stage 8B — tenant CSR primitives"
git push origin main
# CI red: E0599 'verify_signature' not found on X509Certificate — fixed by
#         removing it (Stage 2 TODO) rather than pulling in the `verify`
#         x509-parser feature which brings in ring.
```

Then two API-shape iterations over `Name` / `RdnSequence`:

```bash
# round 1 fix
git commit -am "fix(pki): x509-cert 0.2 Name is a type alias, not a newtype"
git push origin main
# CI red again: expected RdnSequence, found Vec<RelativeDistinguishedName>

# round 2 fix (reversed the previous)
git commit -am "fix(pki): RdnSequence IS a tuple struct — wrap the Vec"
git push origin main
# green
```

**Lesson:** don't trust guesses about external-crate API shape
between major versions; iterate with CI if you don't have `cargo
check` on the local machine. x509-cert 0.2: `Name` is a type alias for
`RdnSequence` (a tuple struct wrapping `Vec<RelativeDistinguishedName>`),
not the other way around.

**Git:** `feat(pki): Phase B·E1a Stage 8B — tenant CSR primitives`, with
two follow-up fixes for CI errors.

---

### Session · ops cleanup (task #9)

**What:** clear all accumulated cargo warnings; harden deploy.yml.

**How:**

```bash
# unused deps — pruned by inspection + the cargo warning output
# - hex in common
# - raetia-common + config in service
# - chrono in cli
# Edited each Cargo.toml by hand.

# deprecated TimeoutLayer::new → TimeoutLayer::with_status_code(STATUS, DURATION)
# (note the arg order — StatusCode first, which bit us in CI)

# deploy.yml: force-recreate on service, policy=always on pull,
# docker image rm --force the service image before pull.
```

**Git:** `chore: clear accumulated cargo warnings`, `fix(deploy):
force-recreate service on env change`.

---

### Session · PKI Stage 2C — wire certs into `POST /v1/keys` + startup backfill

**What:** finish Phase B·E1a by actually issuing tenant certs during
key creation. The on-VPS PKI engine (Stage 2A) and the Rust CSR
primitives (Stage 2B) existed but nothing called them. Now they do.

**How:**

1. New orchestrator `pki::issue_cert_for_key(openbao, identity,
   bao_name)` runs the end-to-end flow:
   ```
   build_tenant_tbs(identity)             → TBS DER
   openbao.sign(bao_name, tbs_der)        → raw Ed25519 signature
   assemble_tenant_csr(tbs, signature)    → PEM CSR
   openbao.pki_sign_csr(csr_pem, cn)      → PEM cert (signed by Raetia Root CA)
   x509_parser::parse …                    → serial, notBefore, notAfter
   ```

2. `POST /v1/keys` after the existing key INSERT:
   - Reads tenant's `legal_name` + `v_lei` + `metadata.gleif.country`.
   - Decodes `public_key_b64` into raw 32 bytes.
   - Calls `issue_cert_for_key`; on success UPDATEs the keys row with
     `cert_pem` / `cert_der` / `cert_serial_hex` / `cert_not_before` /
     `cert_not_after` / `cert_issuer_kind = 'raetia-root'`.
   - **Non-fatal on failure** — the key is still returned (without a
     cert) so a partial-OpenBao-PKI rollout doesn't block key
     creation.

3. `GET /v1/keys` grew the cert fields in both the row tuple + the
   `KeySummary` output struct.

4. `main.rs::backfill_tenant_certs()` runs once at service start:
   `SELECT WHERE cert_pem IS NULL AND status='active'`, same flow
   per row. Logs per-key success/failure; one bad row doesn't stop
   the boot. Expected to be a no-op on every boot after the first
   one that follows Stage 2C's deploy.

5. One compile-time guess paid off, one didn't:
   - `ASN1Time::timestamp()` exists in x509-parser 0.16 → green.
   - No other API drift this round.

**Git:** `feat(pki): Phase B·E1a Stage 2C — wire certs into /v1/keys + backfill`.

**Lesson:** when a backfill runs over existing rows, SQL `UPDATE` plus
a `continue` on error is the right shape — no partial progress, each
key is independent. If a tenant legal_name is missing we skip rather
than invent, and the next restart retries.

**Side effect:** the first deploy that includes this change will
run cert issuance against **every** key in the DB (sentinel +
4 demo-anchor tenants + every sandbox key provisioned over the past
weeks). Expect startup to be a bit chattier for ~30 seconds; after
that `cert_pem IS NULL` returns zero rows and startup is back to
normal.

---

### Session · build log + architecture doc

**What:** this document, and `docs/ARCHITECTURE.md`.

**How:** hand-write, no templates. Live in `raetia-service/docs/`.

**Git:** `docs: build log + architecture document`.

---

### Session · PKI Stage 3A — `GET /.well-known/raetia-ca-root.pem`

**What:** service-side half of task #6 — a public, cacheable trust-anchor
discovery endpoint. The AIA/CDP URLs in every tenant cert we issue
already point at `https://api.raetia.swiss/.well-known/raetia-ca-root.pem`
(set in Stage 2A's `openbao-pki-init.sh`); now the URL resolves.

**How:**

1. `pki::RaetiaCa` gained a `from_pem_str(&str)` constructor, factored
   out of `load_from_file`. Same parse path, no behavioural change —
   lets `well_known` and its unit tests build a `RaetiaCa` without a
   filesystem detour.

2. `config::Config` gained `ca_cert_path: String`
   (env: `RAETIA_CA_PATH`), defaulting to
   `/opt/raetia-deploy/data/pki/raetia-ca-root.pem` — the path the
   deploy repo's `ca-init.sh` writes to.

3. `AppState` gained `ca: Option<Arc<RaetiaCa>>`. `main.rs` loads the
   CA at startup via `RaetiaCa::load_from_file(cfg.ca_cert_path)`:

   - `Ok` → logs the fingerprint at INFO.
   - `Err` → logs at WARN with the path and error, state keeps
     `ca = None`. The service still boots; sign/verify don't need the
     CA. The route 503s with a JSON error until a correct CA file is
     in place and the service is restarted.

4. New `routes/well_known.rs` with a pure `render(Option<&RaetiaCa>)`
   helper and a thin axum wrapper. Wired at `.route("/.well-known/
   raetia-ca-root.pem", get(well_known::raetia_ca_root))`. Response
   shape:

   - 200 + `application/x-pem-file` body, the CA PEM.
   - `Cache-Control: public, max-age=3600` — one hour, long enough
     to be useful and short enough that an emergency rotation
     (Phase B·H) propagates within the hour.
   - `X-Raetia-CA-Fingerprint-SHA256: EE:…` — the same colon-uppercase
     shape pilots pin, so a client can confirm its pin without
     re-hashing the body.
   - `ETag: "<fingerprint>"` so conditional GETs are free.
   - 503 + `{"error":"raetia root CA not loaded on this instance"}`
     when `state.ca == None`.

5. Unit tests in the same file: `render(None)` 503 shape, `render(Some)`
   headers + PEM body shape, fingerprint matches the known constant for
   an embedded test CA. The test CA is an inline PEM + the fingerprint
   openssl prints for it — no fixture file, no runtime key generation.

6. `scripts/smoke.sh` step 9: `GET /.well-known/raetia-ca-root.pem` —
   asserts PEM start/end markers, `Content-Type`, a public
   `Cache-Control`, presence of the fingerprint header, and that the
   served body hashes to the fingerprint in the header. If the
   `SMOKE_CA_FINGERPRINT` env is set the check also pins against it
   so a silent CA rotation shows up red in CI.

**Non-goals (task #6 Stage 3B, next session):**

- `raetiactl ca show` — fetch + print subject, fingerprint, validity.
- `raetiactl key cert <key-id>` — GET `/v1/keys/<id>`, extract
  `cert_pem`, print subject + SAN + validity.
- `raetiactl verify --cert-file <path>` — verify a leaf cert chains to
  our Root CA (fetched, or `--ca-file`).

**Git:** `feat(pki): Phase B·E1a Stage 3A — /.well-known/raetia-ca-root.pem + smoke step`.

**Lesson:** the pure `render(Option<&RaetiaCa>) -> Response` split is
the right shape whenever a route handler has both a 503-ish degraded
branch and a 2xx branch — unit-testable without a `PgPool` mock, and
the axum wrapper collapses to a single line.

**Side effect:** CI deploys that don't yet export `SMOKE_CA_FINGERPRINT`
still run step 9 — it just skips the pin check. Add the secret
(Settings → Actions → secrets: `SMOKE_CA_FINGERPRINT =
E5:EC:14:29:7C:6E:8F:1B:E5:13:F8:C5:9A:C3:EC:23:5F:F1:E5:4F:25:9F:1F:14:94:72:5F:EB:B8:7B:95:88`)
and the pin check turns on retroactively.

---

### Session · credential rotation (task #14) + ci.yml workflow_dispatch

**What:** closed out the credential-leak incident filed earlier the
same day (task #14) by rotating every value exposed in a chat
transcript, in order of blast radius. Also added a `workflow_dispatch`
trigger to `ci.yml` so the full push-to-main chain is operator-
triggerable from the Actions UI, with the same seven main-only gates
extended to accept `workflow_dispatch` alongside `push`.

**How (rotation, in order):**

1. **OpenBao service token.** Revoked by accessor (never typed the
   leaked value again), minted a fresh periodic 72h token under the
   `raetia-service` policy, updated `OPENBAO_TOKEN` in
   `/opt/raetia-deploy/.env` via `nano`, force-recreated the service
   container.
2. **`RAETIA_WRITE_KEY` + `RAETIA_DEMO_WRITE_KEY`.** Generated with
   `openssl rand -hex 32`, both set to the same value (Phase A demo
   injects the write key via Caddy), force-recreated service + caddy.
3. **`OPENBAO_DEV_ROOT_TOKEN`.** Orphaned config name — no code or
   compose reference. Removed the line entirely.
4. **`POSTGRES_PASSWORD`.** Reconciled service-side `.env` value with
   `ALTER USER raetia WITH PASSWORD '…'` inside the postgres
   container; fed the new password via heredoc to keep it off the
   command line. Force-recreated postgres + service together.
5. **`OPENCORPORATES_API_KEY`.** Revoked on opencorporates.com;
   minted a new key; updated `.env`; force-recreated service.

Also updated `SMOKE_WRITE_KEY` in GitHub repo secrets to the new
`RAETIA_WRITE_KEY`. Verified live with the UI golden path (scenario A
sign → receiver chain-verify → cert viewer, all five steps green)
before marking #14 complete.

**How (`workflow_dispatch`):**

- `ci.yml` `on:` block grows `workflow_dispatch:` with an optional
  cosmetic `note` input.
- Seven main-only job gates (`image`, `scan`, `sign`, `deploy`,
  `smoke`, `rollback`, `cli-smoke`, `db-tamper-smoke`, `demo-smoke`)
  expanded from `event_name == 'push'` to
  `(event_name == 'push' || event_name == 'workflow_dispatch')`.
- `pr-smoke` stays pinned to `pull_request` only — manual full-chain
  dispatch does not need a fresh runner-local stack.

Operator can now run the full push-to-main chain from Actions UI or
`gh workflow run ci.yml` without an empty-commit push. Use sparingly;
for a re-verification after rotation or unseal, `gh run rerun` on the
existing most-recent run is cheaper because it skips the image build.

**Lesson:** two things interacted well today that wouldn't have a
week ago. (1) The sealed-vault retry loop (task #12) absorbed the
window between rotating the OpenBao token and the service picking up
the new env — no crash-loop, no 502. (2) The `curl_or_die` /
`curl_capture` helpers (task #10) surfaced the stale-env authentication
failure during rotation with a clear "HTTP 500" + body instead of an
exit-22 blackhole. Phase B·O cleanups compounded in exactly the way
they were filed to.

**Side effect:** the `.previous_digest` on the VPS now points at an
image that embeds the pre-rotation `OPENBAO_TOKEN` (via its cached env
block). If a rollback fires later and the retry loop keeps the service
alive, the tokenless state shows as a transient 403 on
`transit/sign/*` in service logs — pre-existing behaviour, worth
noting so a future incident response doesn't misdiagnose.

**Git:** `ci: enable workflow_dispatch on ci.yml` + manual VPS
rotation work (not committed; the `.env` changes live only on the
VPS and intentionally never leave it).

---

### Session · Phase B·O #13 — rollback workflow health-check

**What:** closes the honesty gap in the rollback job surfaced by the
2026-12-22 sealed-vault incident. Rollback now polls `/health` after
restoring the previous image and fails the workflow if the service
never returns 2xx, so GitHub's failed-run email actually fires when a
rollback didn't recover the service.

**How:**

Two files:

1. `scripts/wait-for-service-health.sh` — new. Takes a URL, optional
   max-attempts and interval-seconds. Polls with `curl -sS -o /dev/null
   -w '%{http_code}'`, treating transport failures as 000 (keep
   retrying within budget, like any non-2xx), returns 0 on the first
   2xx, exits 1 with a `::error::` annotation if the full budget runs
   out. Standalone script so the logic can be tested without triggering
   a rollback:

   ```
   ./scripts/wait-for-service-health.sh https://api.raetia.swiss/health 3 1   # green
   ./scripts/wait-for-service-health.sh https://httpstat.us/503        3 1    # red
   ```

   Default budget is 24 attempts × 5s ≈ 2 min — enough for `docker
   compose up -d service` to settle without flagging a transient port
   bind delay; tight enough that the operator isn't left guessing for
   10 minutes whether rollback worked.

2. `.github/workflows/ci.yml` — new step in the rollback job after
   the SSH-ed `docker compose up` that invokes the script against
   `https://api.raetia.swiss/health`. Also added `actions/checkout@v7`
   as the first step since the rollback job previously had none
   (SSH-only, no files from the repo were needed).

**Lesson:** "job reports success" is not the same as "the system
recovered." Distinguishing the two in the pipeline itself means the
GitHub failed-workflow email actually fires for real incidents
instead of silently hiding them behind a misleading green. The 15
lines of YAML here are the exact pattern used to cover that gap in
every production CI chain worth imitating.

**Side effect:** rollback job will take ~up to 2 extra minutes on
failure cases, which is fine since those cases need the extra time
anyway for the operator to see the escalation. Success cases
(service recovers within a few seconds) see no appreciable change
because the script exits at the first 2xx.

**Git:** `ci(rollback): verify restored service is healthy, escalate if not (task #13)`.

---

### Incident + fix · OpenBao sealed → service crash-loop (task #12)

**Symptom:** on 2026-12-22, ~10 minutes after PR #19 merge-to-main
deploy, the live `/health` started returning 502 and the `smoke` job
went red at step 1. Service container showed `Restarting (1) 51
seconds ago` — crash-looping. Logs showed:

```
Error: could not mount OpenBao transit engine
Caused by: ... APIError { code: 503, errors: ["Vault is sealed"] }
```

**Root cause:** OpenBao had come up sealed (likely a docker daemon
side effect of the deploy, or a minor VPS maintenance window —
exact trigger inconclusive but the symptom is routine for production
OpenBao). The service's `ensure_transit_mounted()` returned fatal on
503-sealed, main() propagated the error, Rust panicked, docker
restart-policy fired a fresh container every ~60s, same result.

Caddy returned 502 because the service wasn't listening at all.
Rollback workflow fired on smoke failure and restored the previous
image, but the previous image hit the same sealed-vault wall. Rollback
reported success while the service remained down — see task #13.

**Fix (Phase B·O Level 1, task #12):**

Two changes, both cheap:

1. `crates/service/src/openbao.rs` — `ensure_transit_mounted` now
   retries on "Vault is sealed" with exponential backoff
   (5s → 10s → 20s → 40s → 60s cap), up to a 15-minute total budget.
   Other errors still fatal. New helper `is_sealed_error` matches the
   phrase case-insensitively since vaultrs wraps the message. The
   15-min cap is intentional: longer than that, the service exits so
   the openbao-renew-check workflow and GitHub's failed-run email
   provide the external alerting path. Inside that window the service
   self-recovers the moment an operator unseals; no further operator
   action required.

2. `raetia-deploy/compose/docker-compose.yml` — the openbao image is
   now `${OPENBAO_IMAGE:-openbao/openbao:latest}`, read from `.env`.
   Operator sets it to a pinned digest with:

   ```
   docker inspect raetia-openbao-1 --format '{{.Image}}'
   # paste the sha256:... into .env as OPENBAO_IMAGE=openbao/openbao@sha256:…
   ```

   A pin means `docker compose up -d` can no longer surprise-recreate
   the openbao container by pulling a newer `:latest`. Intentional
   bumps are a two-command sequence documented in DEPLOY.md.

Together, these cover the 95% common case: routine OpenBao restart
turns into "15 minutes of standby, self-heals on unseal, loud WARN
logs the whole time" instead of "silent 502 until an operator
notices."

**Deeper fix deferred:** auto-unseal via a Swiss-hosted KMS (Exoscale
or similar) is the production answer and fits the Phase C HSM
migration naturally — both are "credentials move off the operator's
laptop." Parked for Phase B·E2 / Phase C; not needed to ship the
intended product.

**Lesson:** "crash fast so an operator notices" made sense when we
had no self-healing infrastructure. Now that we have a renewal loop
(fix(openbao)), a scheduled renew-check workflow (task #11), and a
pr-smoke stack (Stage 4 session), the service can afford to be
patient at startup — especially for an error class where the fix is
known, documented, and routinely exercised by the operator.

**Side effect:** DEPLOY.md's "Unseal OpenBao after a reboot" section
updated to reflect the new behaviour (no crash-loop, operator still
runs the same unseal command), and a new "Pin the OpenBao image
digest" section documents the compose change.

**Git:** `fix(openbao): retry transit mount on sealed vault + pin openbao image by digest`.

**Also filed:**
- **#13** — rollback workflow should health-check after restoring an
  image; today it reported success while the service was still 502.

---

### Session · Phase B·O cleanups (#9, #10, #11)

**What:** three small but honest cleanups, run as one pass so the
observability debt doesn't bleed into the pitch window.

**#9 — smoke-bootstrap.sh default LEI alignment**

`scripts/smoke-bootstrap.sh` defaulted `SMOKE_SENTINEL_LEI` to Novartis
AG (`5493007HIVTX6SY6XD66`) while `smoke.sh` step 7 used the GLEIF
Foundation LEI (`254900OPPU84GM83MG36`) as `SANDBOX_LEI`. The live
sentinel was bootstrapped with the env override, so it worked, but a
future re-bootstrap would silently break step 7. Fix: flipped the
`smoke-bootstrap.sh` default to the GLEIF Foundation LEI, and added
an upfront assertion in `smoke.sh` step 7 that queries `/v1/tenants`
and fails loudly with actionable guidance if no anchor exists for
`SANDBOX_LEI`. A future re-bootstrap mismatch now prints "Re-run
smoke-bootstrap.sh with SMOKE_SENTINEL_LEI=…" instead of leaving
later code to guess.

**#10 — smoke.sh observability**

The `curl -sf ... || true` pattern silently converted 4xx/5xx
responses into an empty body, leaving later shell logic staring at
nothing. The classic bite: step 7's old "unexpected shape" error
that actually meant "422 anchor not found." Fix: introduced
`curl_or_die` (`curl -sf` semantics plus "print HTTP status + first
800 bytes of body to stderr before exit") and `curl_capture` (writes
body to a file, echoes the numeric status) at the top of the script.
Replaced every `curl -sf` in strict-success paths with
`curl_or_die`. Step 7's sandbox-provision block rewritten to use
`curl_capture` so the legitimate "skip on demo feature missing"
branch keys off HTTP 404 instead of parsing an error body that may
not exist. Steps 5 (tampered verify) and 8 (OpenCorporates) keep
their plain `curl -s` on purpose — both expect non-2xx responses as
part of normal flow.

**#11 — openbao token renewal alerting**

New `.github/workflows/openbao-renew-check.yml` runs every 6 hours
on cron (plus `workflow_dispatch` for manual check). It SSHes to the
VPS with the same `DEPLOY_SSH_*` secrets as deploy.yml, greps the
`raetia-service-1` container's last 24 hours of logs for the string
"openbao token renewal FAILED" (the exact line the renewal loop
emits on failure), and fails the workflow if any instance appears.
GitHub emails the repo owner on failed scheduled workflows — that's
the alert. The 24h window covers four renewal cycles plus headroom,
so a single missed cadence surfaces across multiple check runs and
gives ~48h of operator lead time before the token's 72h period
expires.

No new VPS infrastructure, no third-party service, no marginal cost.
On success the step also counts "openbao token renewed" successes in
the same window so a `workflow_dispatch` run is readable.

**Lesson:** all three cleanups came from one incident — the Stage 3B
route-syntax bug hiding behind a silent cli-smoke skip. #9 is the
"LEI mismatch would have been caught upfront" fix, #10 is the "the
HTTP status would have told us immediately" fix, #11 is the "the
token death would have paged us before smoke caught it" fix. One
incident, three nudges toward honest observability; all three are
cheap enough to just do.

**Git:** `ci(ops): Phase B·O cleanups — smoke-bootstrap LEI, smoke.sh status+body, openbao renewal alerting`.

---

### Session · PKI task #8 — smoke cert coverage + `docs/eidas/pki.md`

**What:** closes Phase B · E1a. Two deliverables:

1. `scripts/smoke.sh` gains steps 10–11, tier-A cert coverage:
   - **10.a** sentinel key row carries `cert_pem` + `cert_info`.
   - **10.b** `POST /v1/verify-cert-chain` on the sentinel leaf
     returns `valid: true` and `ca.fingerprint_sha256` matches the
     one served by step 9's `/.well-known` — catches silent drift
     between the two surfaces.
   - **10.c** disposable foreign Ed25519 self-signed cert (built on
     the fly with `openssl genpkey` + `openssl req -x509`) is
     correctly rejected. Proves the service doesn't rubber-stamp any
     well-formed cert.
   - **11** unparseable PEM returns `400` with a structured
     `{error: "..."}` body — distinguishes input hygiene from a
     legitimate chain failure.

2. `docs/eidas/pki.md` (new): regulator-facing writeup of the
   Phase B · E1a-as-built PKI. Covers the Raetia Root CA
   (Ed25519/10-year/dual on-disk + OpenBao PKI storage), tenant certs
   (ETSI EN 319 412-1 subject encoding with `LEIXG-<lei>`), the
   issuance flow (tenant never exports private key; service never
   touches CA private key), the three verification surfaces (CLI
   offline, CLI over well-known, HTTP), the five known gaps for Phase
   B · H / E2 / E3 / C / D, and a standards-mapping table. Section 10
   is a change log so future audits can trace which version of this
   document applies to any given deployment.

**How:**

- Smoke step 10 pulls `cert_pem` off the sentinel key row, builds a
  verify body with `jq -cn --arg pem "$CERT_PEM" '{cert_pem: $pem}'`,
  parses the response via `jq -e '.valid == true'`. For the negative
  test the foreign CA + cert are generated into `mktemp -d`, cleaned
  up with `rm -rf`, and sent via the same path.
- Step 11 uses the `curl -s -o /tmp/vcc-bad -w '%{http_code}'` pattern
  (the one task #10 formalises) to capture status and body separately
  on the bad-PEM probe. This also serves as a working example for #10
  — once that task extends the pattern to the earlier steps, the
  "silent exit 22" ambiguity goes away for good.
- `docs/eidas/pki.md` is hand-written, no templates. The intended
  reader is a conformance assessor, a regulated-industry buyer's
  security team, or a counsel doing due diligence. Honest about what
  Raetia is not (not qualified, no CRL, on-disk CA key in Phase B);
  specific about the forward path (Phase B · H revocation, E2 TSA, E3
  vLEI, C HSM + QVI/QTSP, D accreditation) so the reader can map the
  current state to the intended future state without inference.
- `ARCHITECTURE.md`: sibling-docs pointer updated, roadmap line
  rewritten to "Phase B · E1a **complete**" with the known LEI-RDN
  gap tracked as Stage 5.

**Lesson:** the two-way interplay between smoke and docs is cheap and
honest. Step 10.b's fingerprint-match assertion is a regression gate
for the same byte-sequence invariant the `eidas/pki.md §3.2` pinning
story depends on. If one side ever drifts, the smoke goes red before
a pilot calls us about it. For a regulator-facing document, that
single sentence — "we assert this invariant on every deploy; here is
the test" — carries more weight than ten pages of prose.

**Side effect:** step 10.c synthesises an Ed25519 keypair + cert per
smoke run. One `openssl genpkey` + `openssl req -x509` is ~100 ms, so
runtime cost is negligible, and no key material persists on the host
beyond the step. Cleanup is unconditional (`rm -rf "$FOREIGN_DIR"`)
before the request goes out so an exit between generation and send
doesn't leak material into the runner's filesystem.

**Git:** `feat(pki): close Phase B·E1a — smoke tier-A cert coverage + docs/eidas/pki.md`.

---

### Incident · Stage 3B route syntax (`{key_id}` vs `:key_id`) silently 404-ing

**Symptom:** after Stage 3B merged and the service deployed, the live
`GET /v1/keys/{id}` returned `404` with an empty body — axum's default
"no such route" response, NOT the service's own `KeyError::KeyNotFound`
JSON. Surfaced only when the Stage 4 demo UI tried to fetch the
sentinel key via the new cert viewer modal: cli-smoke had been green
the whole time.

**Root cause (two bugs in one incident):**

1. Axum 0.7 uses `:name` syntax for path parameters. `{name}` (which I
   wrote in `routes/mod.rs`) is the matchit-style syntax adopted in
   axum 0.8 — in 0.7 it registers as a literal string match for the
   URL `/v1/keys/{key_id}`, so every real UUID 404s. The handler
   itself was fine; only the route registration was wrong.
2. The cli-smoke step for `raetiactl key cert --pem` was written as
   `if ! raetiactl key cert ...; then echo skipped; exit 0; fi`. The
   intent was to skip gracefully for a sentinel key with no cert
   attached (pre-Stage-2C data). The effect was to skip on ANY
   failure — including the 404 from the broken route — so CI stayed
   green across the regression.

**Fix:**

- `routes/mod.rs`: `/v1/keys/{key_id}` → `/v1/keys/:key_id`.
- `.github/workflows/ci.yml` (cli-smoke step): the skip is now gated
  on `grep -q "has no cert attached"` in the raetiactl stderr. Any
  other failure fails the step red. Pattern applies more generally to
  "catch-all skip" shapes in smoke scripts.

**Lesson:** a smoke step that cannot distinguish a legitimate skip
from a real regression is worse than no step at all — it manufactures
confidence. Related to task #10 (`smoke.sh` observability: capture
HTTP status + body) and now blocks Stage 4's validation path. The
Stage 4 PR picks up both the route-syntax fix and the cli-smoke fix.

**Git:** `fix(routes): Stage 3B route syntax for axum 0.7 + cli-smoke silent-skip guard`.

---

### Session · PKI Stage 4 — demo UI cert viewer + counterparty chain-verify

**What:** the UI side of task #7, with the server changes to back it.
Demo pilots and investors now see the full ETSI 319 412-1 story on the
page itself — not through CLI or curl. Each signer card carries a
"View X.509 cert" link opening a modal with subject / issuer /
bound LEI / validity / SHA-256 fingerprint / raw PEM. The counterparty
"See what X receives" modal now runs a cert-chain check against the
Raetia Root BEFORE the Ed25519 signature check, matching the real
order a regulated verifier would use.

**How:**

Service (new endpoint + shared parse path):

- `pki.rs` gains `CertInspection` (Serialize) + `inspect_cert_pem`,
  and `VerifyChainOutcome` + `verify_leaf_against_ca`. Mirrors the
  CLI's `commands/ca.rs` byte-for-byte in output shape; the two copies
  exist because the CLI must compile without the service, and lifting
  them into a third crate (`raetia-crypto`) is a Phase C refactor.
- `routes/keys.rs` adds `cert_info: Option<CertInspection>` to
  `KeySummary`. `list` and `get_one` populate it via
  `maybe_parse_cert_info`, which swallows parse errors as `None` so a
  single bad historical row cannot 500 the list endpoint.
- `routes/verify_cert_chain.rs` (new, ~60 LOC): `POST /v1/verify-cert-chain`.
  Public (added to `auth::PUBLIC_POST_PATHS`). 503 when `state.ca`
  is None, 400 on cert PEM that does not parse at all, 200 with
  `valid: false, reason: "…"` for a cert that parses but does not
  chain. Mirrors the CLI's `ca verify` exit-code semantics.

Demo (`raetia-deploy/demo-site/index.html`):

- New `.cert-record` CSS block, parallel to the existing GLEIF record
  styles, with a `details.pem` disclosure for the raw PEM. New
  `.party .cert-link` style for the inline action on the signer card.
- `renderParty(p, opts = {})` grows an `opts.certScTab` parameter;
  the scenario renderer passes it only for the signer (`sc.flow.left`).
  A `click` handler attached to `.cert-link` stops propagation so
  clicking the link does not also fire the enclosing GLEIF-record
  handler.
- `openCertModal(scTab)` fetches `/demo-api/v1/keys/{key_id}`, reads
  `cert_info` + `cert_pem`, renders. "No cert attached" degrades
  cleanly with the same copy as the CLI's `raetiactl key cert`.
- `openReceiverModal` inserts a new `rs2a` step between GLEIF
  resolution (rs2) and signature verify (rs3). It pulls the cert via
  `/v1/keys/{key_id}`, posts it to `/v1/verify-cert-chain`, and shows
  "Cert valid · chains to Raetia Root CA · fingerprint EE:…" (truncated
  for the step line). 503 on the chain endpoint (CA not loaded) marks
  the step "pending" with a note and falls through to the existing
  signature verify so the demo narrative continues.

**Non-goals (for later tasks):**

- Smoke coverage of the new endpoint (task #8).
- `docs/eidas/pki.md` — the eIDAS-flavoured writeup of the full chain
  (task #8).
- Lifting the duplicated cert-parse code into a shared sub-crate
  (Phase C).

**Lesson:** the cross-repo narrative check paid off here — the demo
site lives in `raetia-deploy` but reads from the service in
`raetia-service`. Writing both halves in the same session kept the
response shape on `/v1/keys/{id}` honest; otherwise the UI would have
either over-fetched or missed fields.

**Side effect:** `routes/keys.rs::list` now calls `inspect_cert_pem`
for every row with a `cert_pem`. Cost is small (a single parse per
row), and the list endpoint is already read-only and tenant-scoped, so
no latency regression at demo scale. If a future pilot ever lists
>1k keys per request, flip `cert_info` behind a query flag or move
parsing into a lazy field.

**Git:** `feat(pki): Phase B·E1a Stage 4 — demo cert viewer modal + chain-verify step + POST /v1/verify-cert-chain`.

---

### Session · PKI Stage 3B — raetiactl ca show / ca verify / key cert

**What:** CLI side of task #6. Three subcommands wired against the
Stage 3A `/.well-known/raetia-ca-root.pem` endpoint plus a new single-
row `GET /v1/keys/{key_id}` server route. Closes the `raetiactl` loop
on tenant X.509 — pilots, auditors, and the CI deploy chain can now
fetch the trust anchor, inspect any issued leaf, and confirm a chain
without curl or openssl.

**How:**

Server:

- `routes/keys.rs` gains `KeyError::KeyNotFound(Uuid)` (→ 404) and
  a new `pub async fn get_one(State, Path<Uuid>)` that reads the same
  row the `list` endpoint selects, returns the same `KeySummary`
  shape. Wired in `routes/mod.rs` as
  `.route("/v1/keys/{key_id}", get(keys::get_one))`. No new sql: the
  SELECT is parameterised on `key_id` instead of `tenant_id`.

CLI (`crates/cli`):

- `Cargo.toml`: adds `chrono`, `ed25519-dalek`, `hex`, `sha2`,
  `x509-parser` from the workspace (so service and CLI parse the same
  bytes through the same stack).
- `cli.rs`: new top-level `Ca(CaCmd)` with `Show`/`Verify` arms, and
  `KeyCmd::Cert(KeyCertArgs)` added to the existing `key` namespace.
  `ca verify` takes `--cert-file <path>` and optional `--ca-file`
  (defaults to fetching the trust anchor from the configured service
  URL). `ca show` + `key cert` both support `--pem` for raw PEM
  passthrough, and `--json` (global) for scripting.
- `client.rs`: new `get_text(path)` for the non-JSON
  `/.well-known/raetia-ca-root.pem` body.
- `commands/ca.rs` (new, ~300 LOC): shared `inspect_cert` /
  `emit_cert_table` used by both `ca show` and `key cert` so the
  output is pixel-for-pixel identical. `verify_chain` does three
  checks: (1) leaf issuer DN == CA subject DN; (2) now within leaf
  validity window; (3) Ed25519 signature over `tbs_certificate.raw`
  verifies under the CA's SPKI (`ed25519-dalek::VerifyingKey`).
  Richer policy (key usage, EKU, name constraints, path length)
  continues to live in `service/src/pki.rs::TrustAnchors` and will be
  lifted into this CLI when task #7 / task #8 land. On `INVALID`,
  `ca verify` exits code 2 so CI and scripts can gate on it directly.
- `commands/key.rs`: `KeyCmd::Cert(a)` branch calls
  `client.get("/v1/keys/<id>")`, extracts `cert_pem`, delegates to
  `ca::inspect_cert` + `ca::emit_cert_table`. If the key has no cert
  attached, prints a clear remediation message mentioning the
  OpenBao PKI engine, exits non-zero.
- Three unit tests in `commands/ca.rs`: `inspect_cert` field extract
  against an embedded test CA (same PEM as the Stage 3A service unit
  test, so the two sides agree on the fingerprint byte-for-byte);
  `verify_chain` self-chain (issuer==subject, sig verifies under
  own public key) returns VALID; `colon_upper_hex` shape.

LEI extraction (ETSI EN 319 412-1 `organizationIdentifier`,
OID 2.5.4.97) uses `Oid::from(&[2,5,4,97])` rather than the x509-parser
`oid!` macro — the macro's syntax has shifted across patch releases
and the array form compiles on anything 0.16+.

CI (`.github/workflows/ci.yml` → `cli-smoke` job):

- `raetiactl --json ca show` → pins `.fingerprint_sha256` against the
  `SMOKE_CA_FINGERPRINT` secret, same pin as `smoke` job step 9.
- `raetiactl ca show --pem` → round-trip check: PEM body hashes to
  the fingerprint `--json ca show` reports.
- `raetiactl key cert --pem <SMOKE_KEY_ID>` → `ca verify` against
  the fetched trust anchor. If the sentinel key predates Stage 2C and
  has no cert attached, the step prints a skip note and exits 0 so
  the build doesn't go red on a historical gap.

**Lesson:** the pure `render(Option<&RaetiaCa>)` split in Stage 3A's
well_known route had a direct analogue in the CLI: factor
`inspect_cert` + `emit_cert_table` out of the subcommand handlers so
`ca show` and `key cert` share one code path. Two user-facing commands,
one maintenance surface, identical columns. Worth doing before you have
the second caller, not after.

**Side effect:** `--features demo` CLI builds aren't a thing — the
feature gating is service-only. `raetiactl` builds the same with and
without `--release`, and the new deps stay in the dependency tree
regardless.

**Git:** `feat(pki): Phase B·E1a Stage 3B — raetiactl ca show / ca verify / key cert + GET /v1/keys/{id}`.

---

### Session · PR integration smoke (CI job `pr-smoke`)

**What:** every pull request now spins the entire stack up on GitHub's
own runner VM — Postgres + OpenBao + the service built from the PR's
HEAD — and runs `scripts/smoke.sh` against `http://127.0.0.1:8080`
before CI reports green. GitHub provisions the VM for the job and
destroys it on exit; no external infra, no persistent box, no cost per
PR beyond runner minutes.

**How:** new `pr-smoke` job in `.github/workflows/ci.yml`, gated on
`if: github.event_name == 'pull_request'` so `push`-to-main stays on
the production deploy-and-smoke-the-VPS path.

Topology inside the job:

- Postgres via GitHub Actions `services:` (postgres:16-alpine, mapped
  to localhost:5432 with a pg_isready healthcheck).
- OpenBao via `docker run openbao/openbao server -dev
  -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200`. `services:`
  can't override the container command cleanly, so we drive it with
  `docker run`. Dev mode comes up unsealed with a known root token —
  perfect for a throwaway test; never used outside CI.
- A throwaway Ed25519 Root CA generated with `openssl` into
  `/tmp/raetia-pki/raetia-ca-root.pem`. Same shape as
  `raetia-deploy/scripts/ca-init.sh` produces on the VPS, so the
  service's `RaetiaCa::load_from_file` parse + fingerprint path runs
  the same code.
- Service built with `cargo build -p raetia-service --features demo`
  (debug, faster than release; still gets us the `/v1/demo/*` path
  smoke step 7 exercises), started via `nohup ... &`, pointed at the
  three above through env.
- A sentinel tenant + key created in-process via `POST /v1/tenants`
  (Novartis AG LEI, same as `scripts/smoke-bootstrap.sh` default) and
  `POST /v1/keys`, their UUIDs exported as step outputs.
- `scripts/smoke.sh` run with `SMOKE_URL=http://127.0.0.1:8080`,
  `SMOKE_TENANT_ID`, `SMOKE_KEY_ID` from the sentinel step,
  `SMOKE_CA_FINGERPRINT` from the generated CA step — so Stage 3A's
  step 9 pin check is on in CI from day one.

On failure, a trailing step dumps the last 300 lines of the service
and openbao logs so the diagnosis doesn't require a re-run.

**Non-goals:** Caddy config, Let's Encrypt, DNS, the real GHCR image
flow and cosign verification. All of those still live on the
push-to-main `smoke` job that hits the live VPS post-deploy.
OpenCorporates (smoke step 8) is skipped automatically when no API
key is configured — fine for CI.

**Lesson:** GitHub's runner itself IS the disposable VM people usually
reach for Hetzner/DigitalOcean APIs to build. For an integration test
that doesn't need TLS + DNS, you don't need external infra at all —
you just need to stand the stack up on `localhost`.

**Side effect:** `pr-smoke` adds ~2–3 min to PR CI. Trade-off accepted:
`check` catches compilation + unit tests, `pr-smoke` catches the real
HTTP + Postgres + OpenBao + migration + `/.well-known` surface before
merge. The two jobs together are the PR gate; `audit` runs alongside.

**Git:** `ci: pr-smoke job — full stack on runner + smoke.sh against localhost`.

---

### Session · deployment runbook (`docs/DEPLOY.md`)

**What:** operator runbook for the live VPS. Chronological — the
exact commands we ran to go from a bare Infomaniak VPS Lite to
`demo.raetia.swiss` live, section by section, with the current state
of the box as the lead so day-one operators know what they're looking
at before they read the history.

**How:** stitched together from `raetia-deploy/README.md`,
`bootstrap/00_system.sh`, the OpenBao scripts (`openbao-init`,
`-unseal`, `-provision`, `-pki-init`), `scripts/ca-init.sh`,
`scripts/openbao-service-policy.hcl`, `caddy/Caddyfile` +
`caddy/sites.d/demo.raetia.swiss.caddy`, the two demo bootstrap
scripts, `.github/workflows/deploy.yml`, and the three ops-incident
entries in this log. Nothing reverse-engineered — every command is
one that either ran on the live host or lives in the deploy repo.

Structure: (1) current-state inventory as the top section so a new
operator sees the destination before the journey; (2) chronological
walkthrough from fresh VPS to demo live, 11 numbered steps; (3) day-
to-day ops (ship a version, unseal after reboot, rotate tokens, add
a demo viewer, demo-site edits, backups); (4) three known gotchas
distilled from Incidents 1–3 earlier in this log; (5) a
where-things-live quick-reference table; (6) Phase B → Phase C
migration notes for the deploy side.

ARCHITECTURE.md got a one-line pointer to the new doc at the top.

**Lesson:** the deployment history was spread across six files in
two repos plus three incident reports in this log. The runbook makes
the box legible at a glance — any future operator (including me on a
Monday morning) can find the one command they need without archaeology.

**Side effect:** the Caddyfile stash-dance for per-host bcrypt hashes
is now documented explicitly as a Phase A choice with a Phase B exit
plan, which it should have been from the start.

**Git:** `docs: VPS deployment runbook`.

---

## Current status (end of today)

- Phase A: **shipped**, running at `api.raetia.swiss`.
- Phase B · E1a Stage 1: **shipped** (verification side).
- Phase B · E1a Stage 2A: **shipped** (CA imported into OpenBao PKI).
- Phase B · E1a Stage 2B: **shipped** (Rust CSR + sign-csr primitives).
- Phase B · E1a Stage 2C: **shipped** (certs issued on POST /v1/keys +
  one-shot startup backfill).
- Phase B · E1a Stage 3A: **shipped** (`GET /.well-known/raetia-ca-root.pem`
  with fingerprint header, smoke step 9).
- Phase B · E1a Stage 3B: **shipped** (`raetiactl ca show` /
  `raetiactl ca verify` / `raetiactl key cert <id>` +
  `GET /v1/keys/{key_id}` + three new cli-smoke steps).
- Phase B · E1a Stage 4: **shipped** (demo cert viewer modal on signer
  cards + chain-verify step in counterparty modal, backed by
  `POST /v1/verify-cert-chain` + `cert_info` on `GET /v1/keys/{id}`).
- Phase B · E1a: **complete.** Task #8 closed with smoke steps 10–11
  and `docs/eidas/pki.md`. Known Stage 5 gap: `LEIXG-<lei>` RDN not
  populated on sandbox leaves (documented in `eidas/pki.md §7`).
- Phase B · O: **first wave complete** (tasks #9–#13).
  - #9: `smoke-bootstrap.sh` default LEI aligned with smoke.sh step 7 expectation.
  - #10: `smoke.sh` now captures HTTP status + body on failure via
    `curl_or_die` / `curl_capture` helpers; no more silent swallowed 4xx/5xx.
  - #11: `.github/workflows/openbao-renew-check.yml` runs every 6h on
    cron, SSHes to VPS, greps docker logs for "openbao token renewal
    FAILED" in last 24h, fails the workflow on any hit → GitHub emails.
  - #12: service's `ensure_transit_mounted` retries on sealed vault
    with 5s → 60s backoff over a 15-min budget; sibling compose change
    in raetia-deploy pins `OPENBAO_IMAGE` by digest so `docker compose
    up` cannot surprise-recreate the openbao container.
  - #13: rollback workflow now runs `scripts/wait-for-service-health.sh`
    after restoring the previous image; fails the job with an
    `::error::` annotation if `/health` never recovers to 2xx within
    the ~2-min budget.
- Demo at `demo.raetia.swiss`: **live**, password-gated, `noindex`,
  four scenarios, per-user sandboxes, inspector, GLEIF modal,
  counterparty receiver modal, X.509 cert viewer on each signer.
- CI pipeline: **12 jobs including scheduled** —
  `check ×2 · audit · image · scan · sign · deploy · smoke ·
   cli-smoke · db-tamper-smoke · demo-smoke · pr-smoke`, with
   `rollback` gated on smoke failure and now verifying post-rollback
   health, plus a scheduled `openbao-renew-check` every 6h.
- Deps: `sha2 0.11`, `ed25519-dalek 3.0`, `toml 1.2`, `vaultrs 0.8`,
  `appleboy/scp-action 1.0.0`, `github/codeql-action 4`,
  `actions/checkout 7` all pulled through Dependabot in this
  session; all tests green on each.

## Pending

| # | Task | Status |
| --- | --- | --- |
| — | ~~#8 Smoke extension for certs + `docs/eidas/pki.md` writeup~~ | **Shipped — Phase B·E1a complete** |
| Stage 5 | `LEIXG-<lei>` RDN on sandbox leaves (thread `TenantCsrIdentity.lei` through sandbox provisioning) | Optional follow-up |
| — | ~~#9 Phase B·O — align smoke-bootstrap.sh default LEI with smoke.sh step 7~~ | **Shipped** |
| — | ~~#10 Phase B·O — smoke.sh observability: capture HTTP status + body on curl -sf failures~~ | **Shipped** |
| — | ~~#11 Phase B·O — Alerting on "openbao token renewal FAILED" log line~~ | **Shipped** (cron + grep + GitHub failure email) |
| — | ~~#12 Phase B·O — service retries ensure_transit_mounted on sealed vault + compose digest pin~~ | **Shipped** (Level 1 of the three-level auto-unseal plan) |
| — | ~~#13 Phase B·O — rollback workflow health-checks restored service~~ | **Shipped** |
| — | ~~#14 URGENT — rotate leaked production credentials~~ | **Shipped** (OpenBao token, write key, postgres, OpenCorporates all rotated; dev-root-token line removed; SMOKE_WRITE_KEY GitHub secret updated; UI golden path verified live) |
| #2 | Track N · N1 — NGSI-LD envelope on `POST /v1/sign` | After Phase B·E1a |
| #3 | Track N · N2 — Smart Data Models alignment + published `@context` | After N1 |
| #4 | Track N · N3 — Coraine sidecar + publish/subscribe adapter | After N2 |
| Phase B·O (L2) | OpenBao automated-unseal via 1Password service account | Hold; only pull if Level 1 digest pin fails to keep OpenBao running across deploys |
| Phase C-adjacent | OpenBao auto-unseal via Swiss-hosted KMS (Exoscale) | Phase C work, parks here as a reminder |
| Phase B·O | `.env` split (public + secret), one-command bring-up, declarative demo state, tenant DELETE endpoint | Ongoing |
| Phase B·E2 | RFC 3161 qualified timestamps via Swisscom Trust Services TSA | Open |
| Phase B·E3 | vLEI partnership via a GLEIF QVI | Open |
| Phase B·E4 | SD-JWT VC emitter | Open |
| Phase B·E5 | OIDC4VCI / OIDC4VP endpoints | Open |
| Phase C | QTSP partnership for QES-level signatures, QEL qualification | Open |

---

## Commands reference — the top eight you'll keep running

```bash
# ── Pull latest + redeploy (manual, almost never needed because CI does it)
ssh raetia@ov-13292c
cd /opt/raetia-deploy
git pull origin main
docker image rm --force ghcr.io/raetia-labs/raetia-service:latest 2>/dev/null || true
docker compose -f compose/docker-compose.yml --env-file .env pull --policy always
docker compose -f compose/docker-compose.yml --env-file .env up -d --force-recreate service

# ── Unseal OpenBao after any restart
docker compose -f compose/docker-compose.yml --env-file .env exec openbao bao operator unseal  # ×3

# ── Rotate the service token
docker compose … exec openbao bao login -no-print
docker compose … exec openbao bao token create -policy=raetia-service -period=72h -display-name=raetia-service
# → paste new token into /opt/raetia-deploy/.env
docker compose … rm -sf service
docker compose … up -d service

# ── Diagnose: what env does the running container see?
docker inspect $(docker compose … ps -q service) \
  --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -i openbao

# ── Diagnose: service logs
docker compose -f compose/docker-compose.yml --env-file .env logs --tail=100 service
docker compose … logs --since=5m service | grep -iE 'error|warn'

# ── Re-run a smoke locally (manual verification before pushing)
SMOKE_URL=https://api.raetia.swiss \
SMOKE_WRITE_KEY="$RAETIA_WRITE_KEY" \
SMOKE_TENANT_ID='<uuid>' \
SMOKE_KEY_ID='<uuid>' \
  bash scripts/smoke.sh

# ── Caddy: validate + reload after any Caddyfile change on the VPS
docker compose -f compose/docker-compose.yml --env-file .env exec caddy \
  caddy validate --config /etc/caddy/Caddyfile
docker compose -f compose/docker-compose.yml --env-file .env exec caddy \
  caddy reload --config /etc/caddy/Caddyfile

# ── Direct DB access for hand-fixes
set -a
. <(grep -E '^(POSTGRES_USER|POSTGRES_DB)=' /opt/raetia-deploy/.env)
set +a
docker compose … exec postgres \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"
```

---

## Recurring gotchas — the one-page cheat sheet

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Error: migration N was previously applied but is missing in the resolved migrations` on startup | Stale `:latest` cached locally on the VPS from before the new migration landed | `docker pull` manually → `docker compose up -d --force-recreate service`. deploy.yml already does this now. |
| 403 Permission Denied from OpenBao on `transit/sign/tenant-…` immediately after rotating `OPENBAO_TOKEN` | `docker compose restart service` reused the old env block | `docker compose up -d --force-recreate service` (not `restart`). |
| `git pull` on the VPS fails with "Your local changes to the following files would be overwritten" | Per-host edits to `caddy/sites.d/demo.raetia.swiss.caddy` (bcrypt hashes) or `.env` | `git stash push <file>` → `git pull` → `git stash pop` → resolve if needed |
| Smoke step 1 fails with `ERROR: /health did not return an ok shape` | Service is up but response didn't match the expected assertion | Check assertion syntax vs actual response shape — we accept either `{"status":"healthy"}` or `{"ok":true}` |
| Chrome shows a blank page on demo.raetia.swiss despite 200 status | CSP header blocks inline scripts | The Caddyfile CSP block includes `script-src 'self' 'unsafe-inline'`. If it ever drops `'unsafe-inline'`, the demo page's inline JS stops running. demo-smoke step 2 asserts the full CSP prefix. |
| Chain verify returns `ok: false` on the sentinel without any visible tamper | Non-canonical JSON regression | `canonical_event` serialisation drifted — unit tests catch this now. |
| 504 Gateway Timeout on `POST /v1/tenants` with `company_ref` | OC is slow, `REQUEST_TIMEOUT_SECS` default 10s too short | `REQUEST_TIMEOUT_SECS=30` in `.env`. |
| `bao token lookup <token>` echoes the token into shell history | Operator mistake | Always use `bao token lookup -accessor <accessor>` instead. |

---

### Session · Track N·N1 — NGSI-LD envelope on `POST /v1/sign`

**What:** `POST /v1/sign` grew a second payload mode and an output
envelope aimed at the FIWARE / NGSI-LD ecosystem.

- Request accepts either `payload_b64` (unchanged, bytes-exact) or
  `payload_json` (new, canonicalised via RFC 8785 JCS before signing).
  Exactly one of the two must be set; the server returns 400s with
  distinct error codes for the three ways to get that wrong
  (`payload-required`, `payload-ambiguous`, `ngsi-ld-needs-json`).
- Request also accepts `format: "raw" | "ngsi-ld"` (kebab-case,
  default `"raw"`) and an optional `contexts: []` for extra
  `@context` URLs. `format = "ngsi-ld"` requires `payload_json`.
- Response adds `signed_entity: Option<Value>` — populated only on
  the NGSI-LD path. The wrap function rebuilds `@context` to always
  lead with the NGSI-LD core context and Raetia's own context, then
  appends caller-supplied contexts, then anything the caller embedded
  in `payload_json`. It defaults `id`/`type` only when absent, and
  attaches `raetiaSignature` as a Property with algorithm, signature,
  key / tenant / legal-name / LEI, signed-at, canonicalisation tag,
  event hash, and event seq.
- New route `GET /ngsi-ld/context/v1` serves Raetia's JSON-LD
  `@context` as `application/ld+json` (one-day cache). The vocab is
  inlined in the source so a misconfigured deploy cannot 404 it.
- New config knob `RAETIA_PUBLIC_BASE_URL` (default
  `https://api.raetia.swiss`) is used to build the absolute context
  URL inside the envelope so a staging deploy can advertise its own
  host.
- Added four unit tests covering the wrap: object input survives,
  defaults fire for missing id/type, non-object input gets wrapped
  under `"value"`, and caller `@context` gets preserved (appended
  after Raetia's).
- `scripts/smoke.sh` now has step 12 that signs an invoice-shaped
  JSON payload with `format=ngsi-ld` and asserts the response's
  `signed_entity.raetiaSignature.type == "Property"` and the
  `@context` is an array, then fetches `/ngsi-ld/context/v1` and
  checks the content-type + that the `raetiaSignature` term is
  defined.
- Docs: `docs/ngsi-ld.md` (full envelope spec + example request /
  response), `ARCHITECTURE.md §5` updated to the new request/response
  shape for `POST /v1/sign` + the new context route.

**How:**

```
# Workspace crate: new dep
serde_jcs = "0.1"

# Code
crates/service/src/routes/sign.rs
crates/service/src/routes/ngsi_ld_context.rs   (new)
crates/service/src/routes/mod.rs               (wire route)
crates/service/src/config.rs                   (public_base_url)

# Smoke + docs
scripts/smoke.sh                               (step 12)
docs/ngsi-ld.md                                (new)
docs/ARCHITECTURE.md                           (§5 API shape)
```

**Why now:** N·N1 is the cheapest piece of the Track N plan and makes
every subsequent demo scenario (N·N2) and the Coraine sidecar (N·N3)
substantially shorter — they already assume the `signed_entity` shape
documented here. It also means the first FIWARE partner integration
needs no translation layer on their side: `signed_entity` is literally
the broker POST body.

**Compatibility:** the pre-Track-N client stays byte-for-byte
compatible. `payload_b64` with no `format` returns the exact same
response it did yesterday (`signed_entity` is `skip_serializing_if =
"Option::is_none"`).

**Follow-ups (filed):** #3 N·N2 pick Smart Data Model contexts for
the demo scenarios + publish their contexts under Raetia's host; #4
N·N3 ship Coraine sidecar + publish adapter.

---

### Session · Track N·N2a — Scenario @context routes + verify-signature payload_json

**What:** the backend half of N·N2 — enough to let a Track-N signed
entity round-trip (sign → verify) through pure JSON, and to give each
demo scenario a stable, dereferenceable Raetia extension `@context`
that pairs with the matching FIWARE Smart Data Model. The demo UI
still signs via the legacy `payload_b64` path today; the UI reshape
that actually sends SDM-shaped entities ships as N·N2b (task #15).

- Four new routes under `/ngsi-ld/context/<model>/v1`, served as
  `application/ld+json` with a one-day cache:
  - `invoice` — Raetia terms on top of SDM `Invoice`
    (paymentAuthorisation, payer/payee + LEI, due date).
  - `shipment` — Raetia terms on top of SDM `Shipment`
    (chainOfCustody, origin/destination, custody hops).
  - `batch-release` — Raetia's own `BatchRelease` model; no public
    SDM existed for pharma CoA.
  - `reinsurance-settlement` — Raetia's own
    `ReinsuranceSettlement` model; no public SDM existed.
  - Unknown model returns `404` with a structured `{"error": "..."}`
    body so a typo in a caller's `contexts: []` fails hard.
  - Context routes live in `routes/ngsi_ld_context.rs`; the raw
    JSON-LD strings are embedded in the binary so a misconfigured
    deploy cannot 404 them.
- `POST /v1/verify-signature` now accepts `payload_json` alongside
  `payload_b64`. The server JCS-canonicalises `payload_json` to the
  same bytes `POST /v1/sign` signed on the N·N1 path, so a
  counterparty verifies a Track-N signed entity without reproducing
  JCS locally.  Exactly-one-of validation with new `PayloadRequired`
  / `PayloadAmbiguous` / `JcsFailed` 400 variants.
- Unit test coverage in `ngsi_ld_context.rs`: every extension context
  must parse as JSON and declare a `raetia` namespace under
  `https://raetia.swiss/ns/` — guards against a typo in the raw string.
- `scripts/smoke.sh` step 13 covers the whole N·N2a surface:
  - For each of the four scenario contexts: 200 +
    `application/ld+json` + the `raetia` namespace is correct.
  - Unknown model returns `404`.
  - End-to-end JSON round-trip: `POST /v1/sign` with `format=ngsi-ld`,
    then `POST /v1/verify-signature` with the same `payload_json` →
    `valid: true`.
  - Tampered `payload_json` on verify → `valid: false` (proves JCS
    canonicalisation is reproducing the same bytes on both ends).
  - Ambiguous input (`payload_b64` + `payload_json` together) → 400.
- Docs: `ngsi-ld.md` grew §7 "Scenario model mappings" (full SDM →
  extension table) and §8 "Verifying a Track-N-signed entity";
  `ARCHITECTURE.md §5` lists the new route and the extended
  verify-signature body.

**Why split N·N2 into 2a + 2b:** the backend half is a self-contained
ship — new routes, new verify input, smoke coverage, docs — and
touches no demo code. The UI half (scenario builders + toggle) is a
long-but-shallow pass through `demo-site/index.html`. Shipping them
together would have made the PR noisy for reviewers who only care
about the broker-facing surface.

**Compatibility:** same no-op property as N·N1. Clients using
`payload_b64` with no `payload_json` see no change on either
endpoint; the new input shape is additive.

---

### Session · Track N·N2b — Demo UI SDM builders + global NGSI-LD toggle

**What:** the demo site now exercises the Track-N signing path for
real. A chip-style toggle in the top bar — "NGSI-LD · FIWARE" — flips
every scenario between the legacy `payload_b64` call and the Track-N
`format=ngsi-ld` call. The toggle is persisted in `localStorage`, so a
reload keeps the mode.

- Each scenario gained an `ngsiLd: { type, contexts, build(d) }`
  block. `build()` projects the scenario's working document into a
  valid NGSI-LD/SDM entity on demand — payer/payee/manufacturer/etc.
  become Relationships to `dataModel.Organization` entities with the
  URN convention `urn:ngsi-ld:Organization:<LEI>`, and the document's
  value fields land as `{type:"Property", value: ...}`. See
  `demo-site/index.html` for the four builders (Invoice, Shipment,
  BatchRelease, ReinsuranceSettlement).
- Two tiny helpers next to `api()` (`buildSignBody`, `buildVerifyBody`)
  pick the request shape by the toggle. `lastSigned[sc.tab]` now
  carries `{mode, signature_b64, signed_entity}` so verify reproduces
  whichever payload shape the sign used — tamper-detection still fires
  on the NGSI-LD path because the entity is re-derived from the
  (possibly tampered) working doc at verify time.
- Sign feedback: in NGSI-LD mode the signature panel also renders the
  returned `signed_entity` JSON (collapsed to ~260px, monospace). The
  API-call inspector shows entity type + id + "signed_entity returned
  (N contexts)" instead of a `payload_b64` shortHex.
- Per-scenario banner above each document card summarises the active
  mode: "FIWARE NGSI-LD mode · signs as an `Invoice` entity · context
  `https://api.raetia.swiss/ngsi-ld/context/invoice/v1`". Hidden when
  the toggle is off; shown inline when it's on.
- Counterparty-flow verify (the "📬 See what X receives" modal) now
  routes through `buildVerifyBody()` too, so the full counterparty
  animation works in both modes without a separate code path.
- `scripts/demo-smoke.sh` step 5: static HTML assertion that the
  deployed demo-site carries the toggle, all four SDM builders (via
  their `urn:ngsi-ld:<Type>:` URN prefixes), and at least one
  `urn:ngsi-ld:Organization:` URN. Catches a regression where the
  deployed box hasn't caught up with the source.

**Compatibility:** untouched for users who don't flip the toggle.
`payload_b64` is still the default; nothing in the tamper-evidence or
chain-event surface changed.

**Known rough edge:** `shipment/v1` context types `hopFrom` / `hopTo`
as `@id` (Relationship), but the demo data carries them as string
labels ("Clariant Muttenz", "DB Cargo Rail") rather than Organization
URNs. JSON-LD processors won't choke on that today — the whole entity
still verifies — but for SDM submission (task #16) we'll either
promote hops to `Organization`/`Facility` URNs or relax the typing in
the extension context.

---

### Session · Track N·N2d — Playwright headless smoke for demo UI NGSI-LD flow

**What:** a new `demo-ui-smoke` CI job (tier-B) that opens the live
demo.raetia.swiss in headless chromium and exercises the Track N·N2b
NGSI-LD toggle end-to-end — for every scenario. Catches the class of
regression that tier-A (`demo-smoke.sh`) can't see: changes to
`buildSignBody` / `buildVerifyBody`, deletions of a scenario's
`ngsiLd.build(d)`, the signed_entity preview panel wiring, or a
localStorage persistence bug.

- New folder `demo-ui-smoke/` holds the whole suite: `package.json`
  pinning `@playwright/test@1.66.1` (older 1.49 had GHSA-7mvr-c777-76hp
  on playwright's own browser downloader), `playwright.config.ts`
  (chromium only, prod baseURL, basic_auth via env), and a single
  `tests/demo-ui.spec.ts`.
- The spec parameterises over the four scenarios. For each, it:
  * flips the top-bar NGSI-LD toggle on and waits for the per-scenario
    banner (which already names the SDM entity type + extension
    context URL — asserted verbatim);
  * clicks Sign and intercepts the POST /demo-api/v1/sign on the
    network layer, asserting `format === "ngsi-ld"`, `payload_json.type`
    matches the scenario's SDM entity, and `contexts[]` contains the
    scenario's extension context;
  * asserts the response `signed_entity` has `type` matching the SDM
    type, `id` starting with `urn:ngsi-ld:<Type>:`, a three-entry
    `@context` (NGSI-LD core + Raetia core + scenario extension),
    every party rendered as a Relationship to `urn:ngsi-ld:Organization:<LEI>`
    (both signer and verifier LEIs expected), and a `raetiaSignature`
    Property with `algorithm: "Ed25519"` + `canonicalization: "RFC8785-JCS"`;
  * asserts the UI's `.ngsi-signed-entity pre` panel renders;
  * verifies → expect `.verdict-big.ok`;
  * tampers → verifies → expects `.verdict-big.bad` (proves JCS
    canonicalisation round-trips through the UI's rebuild path).
- A separate test covers the toggle itself: starts from a clean
  `clearCookies` state, asserts it's off by default, flips it on,
  reloads, and confirms the mode survived the trip through
  `localStorage`.
- New CI job `demo-ui-smoke`: `needs: demo-smoke`, main-only, caches
  npm by `demo-ui-smoke/package-lock.json`, runs `npx playwright
  install --with-deps chromium` then `npx playwright test
  --reporter=list`, and uploads the HTML report on failure as a
  7-day artefact.

**Why now:** every FIWARE partner integration we're lining up (SDM
contribution in task #16, the upcoming FIWARE DSC track) consumes
exactly the `signed_entity` shape this test pins down. Without a
headless check in CI, the next time someone reshapes a scenario
builder we'd learn about it from a DSC conformance failure instead
of from our own pipeline.

**Compatibility:** purely additive. Tier-A `demo-smoke` is
unchanged; this new job runs after it on main only, same secrets.
The N·N2b service / demo surface isn't touched.

---

### Session · Track N·N3 — Coraine NGSI-LD broker sidecar (pure-NGSI-LD, no wrapper)

**What:** stood up Coraine as an NGSI-LD context broker next to the
service. Did **not** add any Raetia-side proxy of the broker API —
keeping the service surface single-purpose (sign + verify + chain) was
a hard constraint re-stated by Chandra mid-session. Clients publish and
subscribe to the broker directly via standard NGSI-LD; the broker-side
auth is a Caddy-injected shared secret in Phase A, a DSC JWT in Phase B.

- `raetia-deploy` (separate PR, already merged): new `broker` service
  in docker-compose (`quay.io/seamware/coraine:testing`, pinned via
  `BROKER_IMAGE` in `.env`), `broker.raetia.swiss` Caddy site (public
  GET, authed POST/PATCH/DELETE), `/demo-api/broker/*` reverse-proxy on
  demo.raetia.swiss so the demo UI can publish without seeing the
  broker write key, demo-site "Publish to broker" chip wired to post
  the `signed_entity` after a successful sign.
- `scripts/smoke.sh` step 14 (this PR): sign → `POST
  broker.raetia.swiss/ngsi-ld/v1/entities` → `GET
  broker.raetia.swiss/ngsi-ld/v1/entities/<id>` → `POST
  /v1/verify-signature` on the fetched entity. Asserts the
  `raetiaSignature.value.signatureB64` is byte-identical before and
  after the broker round-trip, and that an independent re-verify
  returns `valid:true`. Skips (not fails) if the broker is unreachable
  so dev runs without a broker still work.
- `docs/ngsi-ld.md` §10 "Publishing to a broker (Track N·N3)" with a
  worked sign → publish → fetch → re-verify example; §11 is now the
  Next tracks list (N·N2c + DSC).
- `docs/ARCHITECTURE.md` — not touched; the broker lives in raetia-deploy
  and the service has no new routes to list.

**Design principle re-stated:** Raetia does one thing — sign bytes with
a verified-identity key and append to a hash-chained provenance log.
The broker speaks pure NGSI-LD. Everything that talks to the broker
(demo UI, smoke, future DSC consumers) goes through the broker's own
API; Raetia never shadow-implements NGSI-LD endpoints. That keeps the
Raetia service surface small, the SDM submissions straightforward, and
the Phase B DSC swap a one-line Caddy change rather than a code
rewrite.

**Not shipped in this PR (deliberately):**
- No `POST /v1/publish` on the service.
- No `publish_to_broker` flag on `/v1/sign`.
- No `tenants.broker_url` column.
- No `BrokerClient` in the service. The service doesn't know the
  broker exists.

**Phase B / follow-ups:**
- Pin the Coraine image to an immutable `<version>-<date>-<sha>` tag
  once we've burned in `:testing` for a week.
- Wire Coraine's `authorization` plugin for DSC JWT validation when
  the DSC track lands.
- Add a demo-ui-smoke step that ticks the broker chip and asserts the
  published entity is retrievable from `broker.raetia.swiss`.

---

## 2026-12-29 — Track N·N2c (SDM submissions) + Phase B·O #17 interim (seal watch via kChat) + credential drift fix

Three parallel strands landed today.

### N·N2c — 5 Smart Data Model PRs on `smart-data-models/incubated`

All five opened under contributor **Chayus Holdings GmbH** (Zurich,
CH; LEI applied for via BFS, status pending), from user `ccsr`
(developer@chayus.com):

| PR | Model | Folder | Notes |
|---|---|---|---|
| [#287](https://github.com/smart-data-models/incubated/pull/287) | **RaetiaSignature** | `CROSSSECTOR/Trust/` | New subject folder. Ed25519 over RFC 8785 JCS. GLEIF LEI pattern enforced. |
| [#288](https://github.com/smart-data-models/incubated/pull/288) | **Invoice** | `CROSSSECTOR/SupplyChain/` | New subject folder. Distinct from SMARTHEALTH FHIR Invoice. |
| [#289](https://github.com/smart-data-models/incubated/pull/289) | **Shipment** | `CROSSSECTOR/SupplyChain/` | Cold-chain fields, relationships to Invoice + BatchRelease. |
| [#290](https://github.com/smart-data-models/incubated/pull/290) | **BatchRelease** | `CROSSSECTOR/SupplyChain/` | QP / food-safety / chemical release, no embedded signature. |
| [#291](https://github.com/smart-data-models/incubated/pull/291) | **ReinsuranceSettlement** | `CROSSSECTOR/Finance/` | New subject folder. Cedent, reinsurer, broker all LEI-identified. |

Common principles across the five: GLEIF LEI as identity anchor,
no embedded signatures (attestation always rides a separate
RaetiaSignature entity), broker.raetia.swiss cited as live
reference.

Discussion issue drafted on `smart-data-models/data-models` to
flag the set to SDM maintainers.

### Demo site Open Standards strip

`raetia-deploy/demo-site/index.html` gained a `.standards` section
under the WHO/WHAT/PROOF/TRAIL cards. Left block: NGSI-LD ·
ETSI GS CIM 009 v1.9.1 + live `broker.raetia.swiss` chip + RFC 8785
JCS + Ed25519. Right block: five amber "incubating" chips linking
to the PRs above. Each chip carries a tooltip tying the model to
the demo scenario it backs. When an SDM PR merges, flip
`class="std-chip incubating"` → `class="std-chip live"` and
re-point the href. Live on demo.raetia.swiss as of the merge of
raetia-deploy PR #15.

### Phase B·O #17 interim — openbao-seal-watch workflow

Investigated the full auto-unseal plan. Infomaniak Barbican
(OpenStack KMS) is the target — Infomaniak's docs at
`docs.infomaniak.cloud/identity/policies/barbican/` confirm it's
available on their Public Cloud as a bundled service (no separate
line item). OpenBao has no native Barbican seal driver, so the
Phase 2 integration is a sidecar that fetches shards via an
OpenStack Application Credential and pipes them into
`bao operator unseal`. **Parked** until the "Raetia" Public Cloud
project on Chayus's Manager finishes provisioning (status
`Processing` as of this log entry).

Shipped as interim mitigation: `.github/workflows/openbao-seal-watch.yml`
on cron `*/5 * * * *`. Flow:

1. `curl https://api.raetia.swiss/readyz` from the GitHub runner.
   If 200, exit 0 — most runs end here.
2. On non-200: SSH to VPS, run `bao status`, classify as one of
   `sealed` / `unsealed-but-readyz-red` / `container-missing` /
   `bao-status-failed`.
3. POST a classification-specific message to kChat via incoming
   webhook (secret `KCHAT_ALERT_WEBHOOK_URL`).
4. `exit 1` so GitHub emails `developer@chayus.com` on the
   failed scheduled workflow — belt-and-braces alongside the kChat
   push.

Replaces the 26-min manual-detection window observed on the
2026-12-24 Shamir-unseal event with a 5–10 min automated one.

### Infomaniak kSuite + kChat setup (one-time)

- Logged in to Manager as Chayus Holdings GmbH legal rep.
- Verified kChat is active on the kSuite subscription (expires
  Dec 11, 2027). 1/200 users, 1/10 public channels.
- Created private channel `#raetia-ops-alerts`, added incoming
  webhook titled "OpenBao seal watcher", username `raetia-ops`,
  locked to the channel. URL stored in 1Password + set as the
  GitHub Actions secret above.
- **Unlinked** `raetia.swiss` from kSuite. The domain-add had
  triggered an `autoconfig` CNAME collision (Hostpoint already
  owns `autoconfig.raetia.swiss` for the marketing site's mail
  autodiscovery). Since kChat webhooks and the web UI work on
  Infomaniak's default subdomains, the custom domain was pure
  cosmetic — dropped the collision instead of paying the
  mail-hosting-migration cost. kChat stays at
  `ksuite.infomaniak.com/2660913/kchat/chayus-holdings-gmbh/`.

### ci-smoke credential drift — fixed

A `smoke-live.yml` run was failing at step 3 of `demo-smoke.sh`
with curl exit 22. Direct `GET /health` returned 200;
`/demo-api/health` through the Caddy basic-auth gate returned 401.
Diagnosis: the `BCRYPT_CI_SMOKE` hash in the VPS `.env` had
drifted from the `DEMO_BASIC_AUTH_PASS` GitHub secret — probably
since #14's leak rotation, which covered OpenBao + write key +
Postgres + OpenCorporates but missed this one because
`BCRYPT_CI_SMOKE` had been added to `.env` out-of-band after the
rotation runbook was last updated.

Fix: rotated the password, synced all three places atomically
(1Password, GitHub secret, VPS `.env`), restarted Caddy. Smoke
now green. Runbook added as `docs/DEPLOY.md` §"Rotate the
`ci-smoke` CI credential (three-way sync)" so future rotations
can't silently miss this credential.

**Follow-ups:**

- When the SDM PRs merge, update the demo-site strip chips from
  `.incubating` (amber) to `.live` (green) with hrefs pointing at
  the published catalogue entries.
- When the Infomaniak Public Cloud "Raetia" project goes active,
  build the Barbican-backed auto-unseal sidecar and migrate
  OpenBao's seal driver from Shamir to that pattern. The
  seal-watch workflow stays useful after that ships — it catches
  non-seal red states too.
- kChat mobile app install (currently on FreeOTP setup wait)
  closes the push side of the alert.

---

## 2026-12-30 (evening) — Phase C·P1: sandbox caps + OpenAPI scaffold

Pre-work for opening `demo.raetia.swiss` to the public (Phase C·P2).
Two independent service-side changes shipped on the one branch
`feat/sandbox-caps-and-openapi-scaffold`.

### Sandbox caps

Two env-configurable caps added to `Config`:

- `SANDBOX_MAX_KEYS` (default 20)
- `SANDBOX_MAX_SIGNS_PER_KEY` (default 200)

Enforcement sits in the two hottest demo paths:

- `POST /v1/keys` — after the tenant-exists check, read
  `tenants.is_sandbox` on the same row. If sandbox, count current keys
  for the tenant; if `>= SANDBOX_MAX_KEYS`, return HTTP 429 with
  `KeyError::SandboxKeyCapExceeded`. The message is explicit that
  `POST /v1/demo/sandbox/reset` does NOT lift this cap (reset clears
  events only).
- `POST /v1/sign` — extended the existing key+tenant lookup to also
  pull `t.is_sandbox`. If sandbox, count events for this `key_id`; if
  `>= SANDBOX_MAX_SIGNS_PER_KEY`, return HTTP 429 with
  `SignError::SandboxSignCapExceeded`. This cap IS reset by
  `/v1/demo/sandbox/reset`.

Real (non-sandbox) tenants bypass both checks entirely. Chose
per-request `COUNT(*)` over a running counter because both endpoints
already touch the DB and one extra indexed count is cheaper than a
counter column + migration + concurrency reconciliation.

### OpenAPI 3.1 + Swagger UI scaffold

Added `utoipa 4` and `utoipa-swagger-ui 7` (with `axum` feature) to the
workspace. New `src/openapi.rs` module defines the aggregate `ApiDoc`.
Two routes mounted outside the auth layer, before the body-limit + timeout
layers:

- `GET /openapi.json` — raw OpenAPI 3.1 document
- `GET /docs` — Swagger UI (click-to-try)

Only two handlers annotated this round:

- `health::health`
- `verify_signature::verify`

Each annotated with `#[utoipa::path(...)]`. `VerifyRequest`,
`VerifyResponse`, and `TenantAuthority` got `#[derive(ToSchema)]`. The
remaining public handlers (`tenants`, `keys`, `sign`, `events`,
`verify`, `verify-cert-chain`, `well_known`, `ngsi-ld` contexts) will
be annotated in follow-up PRs on this branch's successors — the
annotations are additive, no structural refactor needed. The demo
endpoints under `/v1/demo/*` are deliberately out of scope — they are
feature-gated for demo-site use only.

### Smoke-test extension

New step 15 in `scripts/smoke.sh` probes:

1. `GET /openapi.json` returns 200 with a valid OpenAPI 3.x document
   that contains `paths./health.get` and
   `paths./v1/verify-signature.post`.
2. `GET /docs/` returns 200 with a body containing the string
   `swagger-ui` (the Swagger UI landing HTML).

Both probes gate on the smoke-test runner, so any future refactor that
accidentally un-mounts the docs routes fails CI.

### What this does NOT ship

- Per-IP rate limits at Caddy — landing in Phase C·P2 together with the
  basic_auth drop
- `/sandbox/reset` deleting keys alongside events — kept as a future
  UX refinement
- Annotations for the other 8 public handlers — follow-up PRs

### Follow-ups filed

- Phase C·P2 — drop basic_auth from `demo.raetia.swiss`, add Caddy
  per-IP rate limits, generate anonymous session UUIDs client-side so
  each browser gets its own sandbox tenant.
- Phase C·P3 — rewrite the raetia.swiss marketing site to link to
  `demo.raetia.swiss`, `broker.raetia.swiss`, the five open SDM PRs,
  the Swagger UI at `/docs`, and mention the ISTTP alignment arc.

---

## 2026-12-31 — OpenAPI annotations completed on the remaining 6 public endpoints

Phase C·P1 shipped the OpenAPI scaffold with only `/health` and
`/v1/verify-signature` annotated. This session fills in the rest so the
Swagger UI at `api.raetia.swiss/docs` is a real reference and the "full
spec" claim on the new `raetia.swiss/how-it-works.html` page is honest.

### What was annotated

- `tenants::create` + `tenants::list` — tenant CRUD
- `keys::create` + `keys::list` + `keys::get_one` — key CRUD
- `sign::create` — sign + append-to-chain
- `sign::list` — `GET /v1/events`
- `sign::verify` — `GET /v1/verify` (chain replay)
- `verify_cert_chain::verify` — cert-chain re-verify
- `well_known::raetia_ca_root` — trust-anchor discovery (PEM)

### Pattern

Each handler got a `#[utoipa::path(...)]` attribute with the HTTP method,
path, tag, request_body or params, and a list of plausible response status
codes. Each request/response struct got `#[derive(ToSchema)]`; each query
struct got `#[derive(IntoParams)]`. Complex nested types that would have
cascaded a dozen more schema derives (GleifRecord, OcRecord, CompanyRef,
CertInspection, VerifyChainOutcome, serde_json::Value) were annotated with
`#[schema(value_type = Object)]` as pragmatic escape hatches — the full
shape still lives in the Rust source and the handler returns it verbatim;
the spec just advertises it as a free-form object. A future PR can
complete the nested types without blocking the main annotation set.

### Deliberately NOT annotated

- `/v1/demo/*` — feature-gated on `--features demo`; production spec
  should not advertise endpoints production binaries don't compile in.
- `/ngsi-ld/context/...` — static JSON-LD files, not CRUD endpoints.

### Smoke-test regression guard

`scripts/smoke.sh` step 15 now asserts every one of the 12 annotated
path+method combinations exists in the published `/openapi.json`. Adding
a new public route without an annotation will fail that step loudly.

### Tags

Grouped as health / tenants / keys / sign / events / verify / well-known —
same grouping the how-it-works page's endpoint reference uses, so a
visitor reading both sees the same shape.

---

End of log.
