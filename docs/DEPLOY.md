# Deployment · VPS runbook

Operator runbook for the Raetia PoC box behind `api.raetia.swiss` and
`demo.raetia.swiss`. Chronological: the commands we actually ran, in
the order we ran them, with the current state of the live host at the
end. Keep this honest — when something changes on the box, change this
file in the same PR.

Related docs: `ARCHITECTURE.md` (what the service does) and
`BUILD-LOG.md` (session-by-session history with `What / How / Lesson /
Side-effect` entries). Infrastructure code lives in the sibling repo
[`raetia-deploy`](../../raetia-deploy/) — this document explains how we
drove it on the live host.

---

## 1. Current state (as of this writing)

| Item | Value |
| --- | --- |
| Hostname | `ov-13292c` |
| Provider | Infomaniak VPS Lite |
| OS | Ubuntu 26.04 LTS |
| Shape | 4 vCPU · 8 GB RAM · 160 GB NVMe · 1 Gbps |
| Public IPv4 | `200.234.77.205` |
| Operator user | `raetia` (passwordless sudo, docker group) |
| Deploy dir | `/opt/raetia-deploy` (git clone, auto-pulled by CI) |
| Firewall | UFW: 22, 80, 443 open; all else denied |
| Intrusion | fail2ban enabled |
| Container runtime | Docker CE + compose plugin (apt from download.docker.com) |
| Image verification | cosign v2.4.1 in `/usr/local/bin/cosign` |
| Swap | 4 GB `/swapfile`, `vm.swappiness=10` |

Containers (all on the `raetia` compose network):

| Container | Image | Role |
| --- | --- | --- |
| `raetia-postgres-1` | `postgres:16-alpine` | Primary store (schema `raetia`) |
| `raetia-openbao-1` | `openbao/openbao:latest` | Transit (Ed25519) + PKI (Root CA) |
| `raetia-service-1` | `ghcr.io/raetia-labs/raetia-service:latest` | Rust API — the service |
| `raetia-caddy-1` | `caddy:2-alpine` | TLS + reverse proxy + static demo site |

Public endpoints:

| Host | Served by | Notes |
| --- | --- | --- |
| `api.raetia.swiss` | Caddy → `service:8080` | Public API; writes require `X-Raetia-Key` |
| `demo.raetia.swiss` | Caddy static + `/demo-api/*` reverse-proxy | basic-auth gated; `X-Raetia-Key` injected server-side so page JS never sees it |

Trust anchor:

- Raetia Root CA — self-signed Ed25519, 10-year validity, subject
  `C=CH, O=Raetia Labs AG, CN=Raetia Root CA`.
- SHA-256 fingerprint
  `E5:EC:14:29:7C:6E:8F:1B:E5:13:F8:C5:9A:C3:EC:23:5F:F1:E5:4F:25:9F:1F:14:94:72:5F:EB:B8:7B:95:88`
- Stored as PEM on disk under `/opt/raetia-deploy/data/pki/`
  (`raetia-ca-root.pem` world-readable, `raetia-ca-root.key.pem`
  `0400 raetia:raetia`) AND imported into OpenBao's `pki/` mount with
  the same bytes, so the fingerprint is preserved across the file
  and the engine.
- Tenant certs are issued by the `pki/roles/tenant-signer` role,
  TTL 2 years, issuer `C=CH, O=Raetia Labs AG, OU=Tenant, CN=<legal_name>`,
  SAN carries `organizationIdentifier=LEIXG-<lei>`.

Persistent state on host:

```
/opt/raetia-deploy/
├── .env                             # secrets: POSTGRES_PASSWORD, OPENBAO_TOKEN,
│                                    # RAETIA_WRITE_KEY, RAETIA_DEMO_WRITE_KEY, ACME_EMAIL
├── compose/data/
│   ├── postgres/                    # Postgres volume
│   ├── caddy/                       # ACME account + Let's Encrypt certs
│   ├── caddy-config/
│   └── caddy-logs/
└── data/pki/
    ├── raetia-ca-root.pem           # trust anchor (publishable)
    └── raetia-ca-root.key.pem       # CA private key (0400, DO NOT ROTATE)
```

OpenBao raft storage lives in the named volume `raetia_openbao_data`
(not bind-mounted on purpose — the only recovery path is from the
unseal keys + root token in the password manager).

---

## 2. From zero to `demo.raetia.swiss` — chronology

Every step below ran on the current live host at least once. Re-running
most of them is either idempotent or guarded.

### Step 1 · Provision the VPS

- Ordered an Infomaniak VPS Lite (4/8/160) in `GRA` (Gravelines).
- Chose Ubuntu 26.04 LTS at provisioning time.
- Received an IP and the default `ubuntu` user with our SSH key.
- Pointed DNS at the host:
  - `api.raetia.swiss`  A → `200.234.77.205`
  - `demo.raetia.swiss` A → `200.234.77.205`
- Waited for DNS to settle before touching Caddy, so Let's Encrypt's
  HTTP-01 challenge would succeed on first start.

### Step 2 · First-boot bootstrap (one-shot)

As the default `ubuntu` user over SSH:

```bash
curl -fsSL https://raw.githubusercontent.com/raetia-labs/raetia-deploy/main/bootstrap/00_system.sh \
  | sudo bash
```

`bootstrap/00_system.sh` is idempotent and does, in order:

1. `apt update && apt -y upgrade`
2. Installs base packages: `ca-certificates curl gnupg git ufw fail2ban
   unattended-upgrades rsync htop jq zsh vim`.
3. Downloads cosign v2.4.1 into `/usr/local/bin/cosign` (the CI deploy
   workflow verifies the signed image before `docker compose up`).
4. Creates a 4 GB swapfile at `/swapfile`, adds it to `/etc/fstab`,
   sets `vm.swappiness=10` via `/etc/sysctl.d/99-raetia-swappiness.conf`
   (OpenBao + Postgres prefer RAM; swap is for cushion, not routine
   use).
5. Enables unattended-upgrades.
6. Resets UFW, allows 22/80/443, enables it.
7. Enables fail2ban.
8. Installs Docker CE + compose plugin from Docker's own apt repo.
9. Creates the `raetia` user, adds it to `docker`, copies
   `/home/ubuntu/.ssh/authorized_keys` so the operator keeps SSH access
   via `raetia@`, grants passwordless sudo (Phase A convenience —
   Phase C tightens this).
10. Clones `raetia-deploy` into `/opt/raetia-deploy` (or `git pull`s
    if it's already there).

The script prints a next-steps block when done. From that point on,
stop using `ubuntu@` and log in as `raetia@`.

### Step 3 · First `.env`

```bash
ssh raetia@200.234.77.205
cd /opt/raetia-deploy
cp .env.example .env
```

Edit `.env` and set:

- `POSTGRES_PASSWORD` — `openssl rand -hex 24`.
- `RAETIA_HOST=api.raetia.swiss`, `ACME_EMAIL=developer@chayus.com`.
- `RAETIA_WRITE_KEY` — `openssl rand -hex 32`. This is the shared secret
  mutating `/v1/*` endpoints require in the `X-Raetia-Key` header.
- `RAETIA_DEMO_WRITE_KEY` — in Phase A this is set equal to
  `RAETIA_WRITE_KEY`; in Phase B it will become a scoped demo-only
  token (see `ARCHITECTURE.md §9`).
- `OPENBAO_TOKEN` — leave blank for now; filled in after Step 5.
- `DATABASE_URL` — rewrite the password portion to the new
  `POSTGRES_PASSWORD`.
- `OPENCORPORATES_API_KEY` — left blank for the demo (GLEIF-only).
- `SERVICE_IMAGE=ghcr.io/raetia-labs/raetia-service:latest`.
- `SANDBOX_MAX_KEYS` (optional, default `20`) — per-sandbox cap on how
  many keys a demo-site visitor can mint before `POST /v1/keys` starts
  returning HTTP 429. Real tenants bypass. Added in Phase C·P1 as
  back-pressure for when `demo.raetia.swiss` goes public.
- `SANDBOX_MAX_SIGNS_PER_KEY` (optional, default `200`) — per-sandbox-key
  cap on how many sign events the visitor can append before
  `POST /v1/sign` returns HTTP 429. Clearable with
  `POST /v1/demo/sandbox/reset`. Real tenants bypass.

### Step 4 · Bring up Postgres, OpenBao, and Caddy

```bash
cd /opt/raetia-deploy
docker compose -f compose/docker-compose.yml --env-file .env up -d \
  postgres openbao caddy
```

- Postgres initializes an empty cluster; the service's migrations
  (crate `service` embeds `sqlx` migrations under `migrations/`) run
  later when the service container starts for the first time.
- Caddy will get a Let's Encrypt cert for `api.raetia.swiss` on first
  request. If DNS isn't ready yet, Caddy keeps retrying — tail with
  `docker logs raetia-caddy-1`.
- OpenBao starts **sealed** — this is correct. The service container
  intentionally doesn't start yet (we haven't filled `OPENBAO_TOKEN`).

### Step 5 · OpenBao one-time init + unseal + provision

Run **once**, inside the OpenBao container.

```bash
docker exec -it raetia-openbao-1 sh /openbao/scripts/openbao-init.sh
```

Prints 5 unseal keys and 1 root token. Copy every line into the
password manager **before the script exits**. They cannot be
recovered.

Then unseal (three of five keys required):

```bash
docker exec -it raetia-openbao-1 sh /openbao/scripts/openbao-unseal.sh
```

The script hides keys from the tty scrollback with `stty -echo`.

Provision the transit mount, the `raetia-service` policy, and a
service-scoped periodic token:

```bash
docker exec -it raetia-openbao-1 sh /openbao/scripts/openbao-provision.sh
```

The policy the script writes is the Phase A policy (transit only). We
later widen it in Step 7. Script prints a `token` value — paste it
into `/opt/raetia-deploy/.env` as `OPENBAO_TOKEN=...` and bring the
service up:

```bash
docker compose -f compose/docker-compose.yml --env-file .env up -d service
```

The root token stays in the password manager — it's for occasional
admin only.

### Step 6 · Raetia Root CA (one-time)

```bash
sudo bash /opt/raetia-deploy/scripts/ca-init.sh
```

Generates an Ed25519 keypair + self-signed root cert (10-year
validity) into `/opt/raetia-deploy/data/pki/`. Idempotent: refuses to
overwrite an existing CA — rotating the root is a Phase B·H plan, not
a slip of the keyboard.

Back up the CA private key off the box the same session:

```bash
# on the VPS
sudo cp /opt/raetia-deploy/data/pki/raetia-ca-root.key.pem ~/raetia-ca-root.key.pem.backup
sudo chown raetia:raetia ~/raetia-ca-root.*.backup
chmod 0400 ~/raetia-ca-root.key.pem.backup

# on the laptop
scp -i Chandra-MacBookAir raetia@200.234.77.205:~/raetia-ca-root.*.backup .
# → store as a Secure Note, label: "Raetia Root CA private key · DO NOT ROTATE"

# then shred the backup, both sides
ssh raetia@200.234.77.205 'shred -u ~/raetia-ca-root.key.pem.backup'
```

Confirm fingerprint matches §1:

```bash
sudo openssl x509 -in /opt/raetia-deploy/data/pki/raetia-ca-root.pem \
  -noout -fingerprint -sha256
```

### Step 7 · OpenBao PKI engine (Stage 2A)

Widen the service policy first — `scripts/openbao-service-policy.hcl`
in the deploy repo is the source of truth.

```bash
COMPOSE="docker compose -f /opt/raetia-deploy/compose/docker-compose.yml --env-file /opt/raetia-deploy/.env"

$COMPOSE exec openbao bao login -no-print        # paste the root token
$COMPOSE exec -T openbao bao policy write raetia-service - \
  < /opt/raetia-deploy/scripts/openbao-service-policy.hcl
```

The widened policy grants the service: `transit/{keys,sign,verify}/tenant-*`,
`pki/sign/tenant-signer`, `pki/{cert/ca,ca/pem}` (read),
`auth/token/{lookup,renew}-self`, and `sys/mounts(/transit)` for the
startup self-check.

Then bring up the PKI mount and import the Root CA bytes:

```bash
sudo bash /opt/raetia-deploy/scripts/openbao-pki-init.sh
```

The script is idempotent and, in order:

1. Enables `pki/` if missing.
2. `max_lease_ttl=87600h` (matches the 10-year root).
3. Imports the on-disk CA bundle (cert + key) into OpenBao via
   `pki/config/ca` — **only if** OpenBao doesn't already have a CA with
   a different fingerprint (refuses to overwrite).
4. Configures AIA/CDP URLs pointing at
   `https://api.raetia.swiss/.well-known/raetia-ca-root.pem` (served by
   task #6, not live yet).
5. Writes the `tenant-signer` role: `allow_any_name=true`,
   `use_csr_common_name=true`, `use_csr_sans=true`,
   `ttl=max_ttl=17520h` (2 years), `ou=Tenant`,
   `organization=Raetia Labs AG`, `country=CH`.

After this step, `POST /v1/keys` on the service issues a tenant cert
in the same transaction (Stage 2C — see `ARCHITECTURE.md §4.2`).

### Step 8 · Mint a fresh service token under the widened policy

The service token minted in Step 5 only had the Phase A (transit-only)
policy. Mint a replacement under the new one:

```bash
$COMPOSE exec openbao bao token create -policy=raetia-service \
  -period=72h -display-name=raetia-service -format=table
```

Paste the new `token` value into `.env` as `OPENBAO_TOKEN=...`, then
**force-recreate the service** so the new env is in the container:

```bash
cd /opt/raetia-deploy
docker compose -f compose/docker-compose.yml --env-file .env rm -sf service
docker compose -f compose/docker-compose.yml --env-file .env up -d service
```

`docker compose restart` would reuse the stale env block — see
"Known gotchas" below.

### Step 9 · Caddy: demo site basic-auth

`caddy/sites.d/demo.raetia.swiss.caddy` holds the demo site's config,
including the basic-auth principals. Each line is one viewer. Generate
a bcrypt hash per viewer:

```bash
docker run --rm caddy caddy hash-password --plaintext 'the-password'
```

Edit the Caddyfile and paste the hash — this file is a tracked git
file, so the live Caddyfile diverges from the repo on the VPS (we
`git stash` the per-host bcrypt hash before every `git pull` and
restore it after):

```bash
cd /opt/raetia-deploy
git stash push caddy/sites.d/demo.raetia.swiss.caddy -m "vps bcrypt hash"
git pull --ff-only origin main
git stash pop

docker compose -f compose/docker-compose.yml --env-file .env exec \
  caddy caddy validate --config /etc/caddy/Caddyfile
docker compose -f compose/docker-compose.yml --env-file .env exec \
  caddy caddy reload --config /etc/caddy/Caddyfile
```

**Lesson** (also in `BUILD-LOG.md`): the Caddyfile holds per-host
secrets. Either accept the stash-dance, or move the hashes to an
env-file. We chose the stash-dance for Phase A to keep the Caddy
config fully declarative; Phase B will move to an env-file.

### Step 10 · Seed demo tenants and provenance chains

From the laptop (not the VPS — the scripts hit the public API):

```bash
cd ~/Documents/Claude/Projects/GLIEF-ADFINIS/raetia-deploy
export RAETIA_URL=https://api.raetia.swiss
export RAETIA_WRITE_KEY='<value from VPS .env>'
bash bootstrap/demo-bootstrap.sh     # 4 scenario tenants + one key each
bash bootstrap/demo-seed-chain.sh    # ~15 historical signed events
```

Idempotent. `demo-bootstrap.sh` creates `demo-treasury-novartis`,
`demo-batch-lonza`, `demo-custody-clariant`, `demo-insurance-zurich`,
each bound to a live GLEIF LEI. `demo-seed-chain.sh` looks tenants up
by LEI (stable) and posts a handful of historical sign events so the
demo page's timeline is populated on first open.

Verify at `https://demo.raetia.swiss` — the sandbox header should
show your basic-auth principal and the timeline for each scenario
should have events.

### Step 11 · CI deploy wiring

Secrets to set in the `raetia-labs/raetia-deploy` repo's GitHub
Actions config:

| Secret | Value |
| --- | --- |
| `DEPLOY_SSH_HOST` | `200.234.77.205` |
| `DEPLOY_SSH_USER` | `raetia` |
| `DEPLOY_SSH_KEY` | PEM for a dedicated deploy key added to `~raetia/.ssh/authorized_keys` |

`.github/workflows/deploy.yml` then runs on every push to `main`. The
inline script:

```bash
cd /opt/raetia-deploy
git pull --ff-only origin main

# Force-remove the cached :latest tag so the next pull hits ghcr.io.
# Prevents stale-image drift (see Incident 1 below).
docker image rm --force ghcr.io/raetia-labs/raetia-service:latest 2>/dev/null || true

docker compose -f compose/docker-compose.yml --env-file .env pull --policy always

# Scoped --force-recreate so .env changes actually propagate into the
# service container (see Incident 2 below).
docker compose -f compose/docker-compose.yml --env-file .env up -d \
  --remove-orphans --force-recreate service
docker compose -f compose/docker-compose.yml --env-file .env up -d --remove-orphans

docker system prune -f --filter "until=168h"
docker compose -f compose/docker-compose.yml --env-file .env ps
```

Image signing is upstream — the service image at
`ghcr.io/raetia-labs/raetia-service:latest` is cosign-signed before it
lands in GHCR, and the Rekor transparency log holds the record.

---

## 3. Day-to-day ops

### Ship a new service version

Push to `raetia-labs/raetia-service:main`. The service's own CI
(`service-deploy.yml`) builds, scans, cosign-signs, publishes to GHCR,
then invokes the deploy workflow in `raetia-deploy` which SSHs into the
VPS. Smoke tier A runs post-deploy. No VPS keyboard needed.

To deploy manually (for a hotfix branch, or when CI is down):

```bash
ssh raetia@200.234.77.205
cd /opt/raetia-deploy
docker image rm --force ghcr.io/raetia-labs/raetia-service:latest 2>/dev/null || true
docker compose -f compose/docker-compose.yml --env-file .env pull --policy always
docker compose -f compose/docker-compose.yml --env-file .env up -d --force-recreate service
```

### Unseal OpenBao after a reboot

OpenBao comes up sealed on every restart. As of Phase B·O #12 the
service does **not** crash-loop — it retries the transit mount every
5 → 60 seconds for up to 15 minutes, logging at WARN each attempt, and
self-recovers the moment you unseal. If 15 minutes elapses without an
unseal, the service exits so the openbao-renew-check workflow and
GitHub's failed-run email surface the incident.

```bash
ssh raetia@200.234.77.205
docker exec -it raetia-openbao-1 sh /openbao/scripts/openbao-unseal.sh
# paste 3 of the 5 unseal keys from the password manager
```

Service picks up on its next retry (seconds). To watch the recovery:

```bash
docker logs raetia-service-1 --tail=20 -f
# expect: "openbao transit engine ready", then "Raetia listening addr=0.0.0.0:8080"
```

### Pin the OpenBao image digest (one-time)

Every openbao-container recreate = sealed state = operator presence
required. `docker compose up -d` without an explicit `--force-recreate`
usually won't touch openbao, but a tag change (`:latest` → new digest)
could. The compose file reads `OPENBAO_IMAGE` from `.env`; pin it by
digest so the engine is stable until you review a bump by hand.

```bash
# on the VPS — read the digest the running container is actually using
docker inspect raetia-openbao-1 --format '{{.Image}}'
# e.g. sha256:f3c60997380e3b52e4b20816d3ef1088ad00fde6efbb7fe0ccf4df8baff4fa7e

# edit .env
sudo nano /opt/raetia-deploy/.env
# set: OPENBAO_IMAGE=openbao/openbao@sha256:f3c60997...

# no restart needed — the pin takes effect on the next recreate, which
# is exactly what we want (never surprise-recreating).
```

To intentionally bump: edit `.env` with a new digest, then:

```bash
cd /opt/raetia-deploy
docker compose -f compose/docker-compose.yml --env-file .env pull openbao
docker compose -f compose/docker-compose.yml --env-file .env up -d --force-recreate openbao
# OpenBao comes up sealed — follow the "Unseal OpenBao after a reboot"
# section above to bring it back online.
```

### Rotate the service's OpenBao token

```bash
COMPOSE="docker compose -f /opt/raetia-deploy/compose/docker-compose.yml --env-file /opt/raetia-deploy/.env"

$COMPOSE exec openbao bao login -no-print   # paste root token

# Mint the replacement BEFORE revoking the current one.
$COMPOSE exec openbao bao token create -policy=raetia-service \
  -period=72h -display-name=raetia-service -format=table

# Update .env in-place; do NOT echo the token.
nano /opt/raetia-deploy/.env

# Force-recreate service so fresh env is in the container.
cd /opt/raetia-deploy
docker compose -f compose/docker-compose.yml --env-file .env rm -sf service
docker compose -f compose/docker-compose.yml --env-file .env up -d service

# Revoke the old token by accessor (never type the old value again).
$COMPOSE exec openbao bao token revoke -accessor <old-accessor>
```

### Rotate the write key (`X-Raetia-Key`)

```bash
# new value
openssl rand -hex 32

# update /opt/raetia-deploy/.env (both RAETIA_WRITE_KEY and
# RAETIA_DEMO_WRITE_KEY in Phase A)
nano /opt/raetia-deploy/.env

# force-recreate the containers that consume it
docker compose -f compose/docker-compose.yml --env-file .env rm -sf service caddy
docker compose -f compose/docker-compose.yml --env-file .env up -d service caddy
```

Clients (`raetiactl`, the bootstrap scripts) need the new value too —
distribute it out-of-band.

### Rotate the `ci-smoke` CI credential (three-way sync)

The `ci-smoke` basic-auth user is used by the `smoke-live.yml` GitHub
Action to hit `demo.raetia.swiss` from the runner. Unlike the human
viewer accounts (`chandra`, `demo-viewer`), this credential lives in
three places that **must all be rotated together**:

| Location | Form | Who writes it |
|---|---|---|
| 1Password → "Raetia CI smoke" | Plaintext | Human, manually |
| GitHub secret `DEMO_BASIC_AUTH_PASS` (raetia-service repo) | Plaintext | `gh secret set` |
| VPS `/opt/raetia-deploy/.env` → `BCRYPT_CI_SMOKE` | Base64-encoded bcrypt hash of the plaintext | SSH + sed |

If any one drifts, `smoke-live.yml` 401s at step 3 of `demo-smoke.sh`
and the whole run exits 22. Silent drift class: can happen on any
earlier rotation that forgets one of the three (this bit us during
Phase B·O #14 — the leak-rotation covered OpenBao + write keys +
Postgres + OpenCorporates but missed `BCRYPT_CI_SMOKE` because it
had been added to `.env` out-of-band).

Caddy 2.7+ requires the **base64-encoded** bcrypt hash in
`basic_auth`, not the raw `$2a$14$…` string. The rotation generates
both forms in one step so they can't drift from each other.

```bash
# --- 1. Generate a new password + its base64-bcrypt hash ---------
NEW_PASS=$(openssl rand -base64 48 | tr -d '=+/' | head -c 32)
RAW_HASH=$(python3 -c '
import bcrypt, sys
print(bcrypt.hashpw(sys.argv[1].encode(), bcrypt.gensalt(rounds=14)).decode())
' "$NEW_PASS")
B64_HASH=$(printf "%s" "$RAW_HASH" | base64 | tr -d "\n")

# --- 2. Store plaintext in 1Password manually -------------------
# Item: "Raetia CI smoke (ci-smoke user)"
# Username: ci-smoke
# Password: $NEW_PASS
# URL: https://demo.raetia.swiss

# --- 3. Update the GitHub secret --------------------------------
gh secret set DEMO_BASIC_AUTH_PASS \
  --repo raetia-labs/raetia-service \
  --body "$NEW_PASS"

# --- 4. Update the VPS .env and restart Caddy -------------------
# Use a heredoc with vars pre-interpolated locally (double quotes
# around the ssh arg so $B64_HASH expands LOCALLY), so the remote
# shell sees the literal hash, not the variable name.
ssh raetia@200.234.77.205 "
  set -e
  cd /opt/raetia-deploy
  if grep -q '^BCRYPT_CI_SMOKE=' .env; then
    sed -i 's#^BCRYPT_CI_SMOKE=.*#BCRYPT_CI_SMOKE=$B64_HASH#' .env
  else
    echo 'BCRYPT_CI_SMOKE=$B64_HASH' >> .env
  fi
  grep '^BCRYPT_CI_SMOKE=' .env
  docker compose -f compose/docker-compose.yml --env-file .env up -d caddy
"

# --- 5. Verify end-to-end from your laptop ----------------------
curl -i -s --max-time 10 \
  -u "ci-smoke:$NEW_PASS" \
  https://demo.raetia.swiss/demo-api/health
# Expect HTTP/2 200 and body {"db":true,"status":"healthy"}

# --- 6. Re-trigger CI -------------------------------------------
gh workflow run smoke-live.yml --repo raetia-labs/raetia-service
```

### Rotate the broker smoke write key (three-way sync)

Same structural pattern as `ci-smoke` above. The broker write key
protects POSTs to `broker.raetia.swiss/ngsi-ld/v1/entities`, is
injected server-side by Caddy on `/demo-api/broker/*`, and is also
sent directly by `smoke.sh` step 14 from the CI runner. It lives in
TWO copies that must rotate together:

| Location | Form | Who writes it |
|---|---|---|
| VPS `/opt/raetia-deploy/.env` → `RAETIA_BROKER_WRITE_KEY` | Plaintext hex | SSH + sed |
| GitHub secret `SMOKE_BROKER_WRITE_KEY` (raetia-service repo) | Plaintext hex (same string) | `gh secret set` |
| 1Password → "Raetia broker write key" | Plaintext hex (same string) | Human, manually |

If the two drift, `smoke-live.yml` step 14 returns 401 from Coraine
(the authed POST path in `caddy/sites.d/broker.raetia.swiss.caddy`)
and the whole smoke exits non-zero. Same silent-failure class as
ci-smoke but the signal is slightly different because broker auth is
a header matcher, not basic_auth.

There is no bcrypt step here — the broker's write key is a plain
shared secret, not a hashed one. Caddy compares it against
`X-Raetia-Broker-Key` with a string `header` matcher.

```bash
# --- 1. Generate a new hex key ----------------------------------
NEW_KEY=$(openssl rand -hex 32)

# --- 2. Store plaintext in 1Password manually -------------------
# Item: "Raetia broker write key"
# Value: $NEW_KEY
# URL: https://broker.raetia.swiss

# --- 3. Update the GitHub secret --------------------------------
gh secret set SMOKE_BROKER_WRITE_KEY \
  --repo raetia-labs/raetia-service \
  --body "$NEW_KEY"

# --- 4. Update the VPS .env and restart Caddy -------------------
ssh raetia@200.234.77.205 "
  set -e
  cd /opt/raetia-deploy
  if grep -q '^RAETIA_BROKER_WRITE_KEY=' .env; then
    sed -i 's#^RAETIA_BROKER_WRITE_KEY=.*#RAETIA_BROKER_WRITE_KEY=$NEW_KEY#' .env
  else
    echo 'RAETIA_BROKER_WRITE_KEY=$NEW_KEY' >> .env
  fi
  grep '^RAETIA_BROKER_WRITE_KEY=' .env
  docker compose -f compose/docker-compose.yml --env-file .env up -d caddy
"

# --- 5. Verify from your laptop ---------------------------------
# Send an authed probe POST through the public broker endpoint;
# a 400 Bad Request (missing @context) means auth passed. A 401
# means the key drifted — rotation didn't take.
curl -i -s --max-time 10 \
  -X POST \
  -H "Content-Type: application/json" \
  -H "X-Raetia-Broker-Key: $NEW_KEY" \
  -d '{}' \
  https://broker.raetia.swiss/ngsi-ld/v1/entities | head -5

# --- 6. Re-trigger CI -------------------------------------------
gh workflow run smoke-live.yml --repo raetia-labs/raetia-service
```

### Alerting on a sealed OpenBao (kChat + GitHub email)

`.github/workflows/openbao-seal-watch.yml` runs every 5 minutes and:

1. Curls `https://api.raetia.swiss/health`. If 200, exits 0.
2. On non-200, SSHes to the VPS and runs `bao status` to classify
   the failure (`sealed`, `unsealed-but-health-red`,
   `container-missing`, `bao-status-failed`).
3. POSTs a classification-specific message to a kChat incoming
   webhook (channel `#raetia-ops-alerts` on Chayus Holdings GmbH's
   kSuite).
4. Exits non-zero so GitHub also emails the repo owner
   (`developer@chayus.com`) on the scheduled-workflow failure.

This is the interim mitigation for Phase B·O #17. It replaces a
26-minute manual detection window (observed on the 2026-12-24
Shamir-unseal event) with a 5–10 minute automated window. Full
auto-unseal via Infomaniak Barbican is deferred until the Public
Cloud project under Chayus Holdings GmbH finishes provisioning.

**Required secrets** on raetia-labs/raetia-service:

| Secret | Value | Source |
|---|---|---|
| `KCHAT_ALERT_WEBHOOK_URL` | `https://kchat.infomaniak.com/hooks/<id>` | kChat → `#raetia-ops-alerts` → channel menu → Integrations → Incoming Webhooks → Add. Title: "OpenBao seal watcher". Lock to channel = on. Username = `raetia-ops`. |
| `DEPLOY_SSH_HOST`, `DEPLOY_SSH_USER`, `DEPLOY_SSH_KEY` | as used by every other VPS-touching workflow | reused — no new secret needed |

**Setup of the kChat channel + webhook (one-time):**

1. Sign in to kChat at `https://ksuite.infomaniak.com/2660913/kchat/chayus-holdings-gmbh/`
   with the Infomaniak account tied to Chayus Holdings GmbH
   (`developer@chayus.com`; 2FA via Infomaniak Authenticator or
   FreeOTP). The team slug `chayus-holdings-gmbh` and Manager org
   id `2660913` are stable.
2. Sidebar → **Add channels → Create new channel**.
   Name: `raetia-ops-alerts`. Type: **Private**. Purpose: "Automated
   alerts from GitHub Actions."
3. Jump directly to the webhook-create form at
   `https://ksuite.infomaniak.com/2660913/kchat/chayus-holdings-gmbh/integrations/incoming_webhooks/add`
   (the equivalent clickpath is: top-left workspace menu →
   **Integrations → Incoming Webhooks → Add**). Fill in:
   - **Title**: `OpenBao seal watcher`
   - **Description**: one-liner describing the GitHub Actions
     cron source — helps future-you remember which integration
     this is
   - **Channel**: `raetia-ops-alerts` (native `<select>` — focus
     and press `r` to jump to it if the dropdown doesn't open on
     click; this is a cross-origin iframe quirk in Chrome)
   - **Lock to this channel**: on (so a compromised URL can't post
     elsewhere in the workspace)
   - **Username**: `raetia-ops`
   - **Save**. Infomaniak lands you on `/integrations/confirm`
     with the webhook URL on screen.
4. Copy the webhook URL (treat as a bearer token — it grants post
   access to the channel). The URL stays valid until revoked from
   the same page; rotating means deleting + re-adding the webhook
   and updating the GitHub secret.
5. Stash in 1Password: new item "Raetia kChat ops-alerts webhook",
   type Secret, URL `https://kchat.infomaniak.com`.
6. `gh secret set KCHAT_ALERT_WEBHOOK_URL --repo raetia-labs/raetia-service --body '<URL>'`.
7. Smoke-test from the terminal (optional but fast confirmation):
   ```bash
   curl -X POST -H 'Content-Type: application/json' \
     --data '{"username":"raetia-ops","text":":rocket: webhook wired up"}' \
     '<URL>'
   ```
   The message appears in `#raetia-ops-alerts` immediately.

**Receiving the alert.** The channel uses Infomaniak's default
subdomain; raetia.swiss is **not** linked to kSuite (the custom
domain was unlinked on 2026-12-29 due to an `autoconfig` CNAME
collision with Hostpoint — mail stays at Hostpoint). Push
notifications require the kChat mobile or desktop app from
Infomaniak; email on every post requires opting in under
Channel → Notification preferences.

**Testing the alert path without an actual seal.** Run the workflow
by hand: Actions → `openbao-seal-watch` → **Run workflow**. On a
healthy service the run exits at step 1 with
`ok — api.raetia.swiss/health returned 200` and does **not** ping
kChat. To exercise the alert path, point the workflow at a bogus
URL for one run, or stop the openbao container briefly on the VPS
(`docker stop raetia-openbao-1` → wait one cron cycle → restart +
unseal).

### Add a demo viewer

Human viewers (not CI) live directly in the Caddyfile via a
`BCRYPT_<USER>` env var — same base64-bcrypt pattern as `ci-smoke`
(see the rotation runbook above for why base64 is required by
Caddy 2.7+). Steps:

```bash
# from laptop — generate BOTH plaintext and base64-bcrypt in one go
NEW_PASS=$(openssl rand -base64 48 | tr -d '=+/' | head -c 32)
RAW_HASH=$(python3 -c '
import bcrypt, sys
print(bcrypt.hashpw(sys.argv[1].encode(), bcrypt.gensalt(rounds=14)).decode())
' "$NEW_PASS")
B64_HASH=$(printf "%s" "$RAW_HASH" | base64 | tr -d "\n")
echo "Password: $NEW_PASS"
echo "Hash:     $B64_HASH"

# → store $NEW_PASS in the viewer's 1Password entry
# → add BCRYPT_NEW_VIEWER=<hash> to /opt/raetia-deploy/.env
# → add `new-viewer {$BCRYPT_NEW_VIEWER}` under basic_auth {} in
#   raetia-deploy/caddy/sites.d/demo.raetia.swiss.caddy and PR it
# → after both are in: docker compose up -d caddy on the VPS
```

Each basic-auth principal gets their own isolated sandbox tenants on
first login (see `ARCHITECTURE.md §9`). Never commit a raw hash to
the Caddyfile — keep hashes in `.env` only so `git pull` on the VPS
doesn't collide with per-host state and the deploy workflow stays
autonomous.

### Update the demo site HTML

`demo-site/index.html` is bind-mounted into Caddy at `/srv/demo-site`.
Push to `raetia-deploy:main`; `deploy.yml` pulls on the VPS within
~15 s. No Caddy reload needed — `file_server` reads live from disk.

### Back up

Three things to back up:

- Postgres: `pg_dump` via `docker exec`. There is no automatic cadence
  in Phase A — the demo state is derivable from GLEIF + a re-run of
  `demo-bootstrap.sh` + `demo-seed-chain.sh`. Phase B adds nightly
  logical dumps to object storage.
- OpenBao raft (`raetia_openbao_data` volume): catastrophic-only
  restore depends on the unseal keys + root token in the password
  manager; the volume itself isn't exported. Tenant private keys exist
  only in this volume.
- The Root CA private key: already in the password manager (Step 6).
  Never regenerate it — doing so invalidates every tenant cert ever
  issued.

---

## 4. Known gotchas

Three production incidents hit during Phase A. All have permanent
fixes in `deploy.yml` now; these are here so you know what to look for
if symptoms recur.

### Gotcha 1 · Stale `:latest` image cached locally

**Symptom:** service restart-loops with
`Error: migration N was previously applied but is missing in the resolved migrations`
after a successful CI deploy.

**Cause:** `docker compose pull` silently reused the locally cached
image tag without hitting GHCR, so the running container is from
*before* the new migration was added.

**Permanent fix** (already in `deploy.yml`):

```bash
docker image rm --force ghcr.io/raetia-labs/raetia-service:latest 2>/dev/null || true
docker compose pull --policy always
```

**Manual recovery** if it ever happens again:

```bash
docker pull ghcr.io/raetia-labs/raetia-service:latest
docker inspect ghcr.io/raetia-labs/raetia-service:latest --format='{{.Id}}'
cd /opt/raetia-deploy
docker compose -f compose/docker-compose.yml --env-file .env up -d --force-recreate service
```

### Gotcha 2 · Stale env in long-running container

**Symptom:** rotated `OPENBAO_TOKEN` in `.env`, service comes back up
but every `transit/sign/tenant-*` call returns 403.

**Cause:** `docker compose restart` and plain `docker compose up -d`
both reuse the existing container's resolved env block — the new `.env`
isn't picked up unless the container is recreated.

**Diagnosis:**

```bash
docker inspect $(docker compose -f compose/docker-compose.yml --env-file .env ps -q service) \
  --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -i openbao
# shows the old token prefix
```

**Permanent fix** (already in `deploy.yml`): scoped `--force-recreate
service` on every deploy.

### Gotcha 3 · Token accidentally pasted into chat

Standard response: revoke by accessor (not value), mint a replacement,
only look at the new value in the terminal.

```bash
# revoke using the accessor from the same output block as the leak
docker exec raetia-openbao-1 bao token revoke -accessor <accessor>

# mint; keep terminal clean
docker exec raetia-openbao-1 bao token create -policy=raetia-service \
  -period=72h -display-name=raetia-service

# write to .env without echo
nano /opt/raetia-deploy/.env

# force-recreate so the new token is in the container
cd /opt/raetia-deploy
docker compose -f compose/docker-compose.yml --env-file .env rm -sf service
docker compose -f compose/docker-compose.yml --env-file .env up -d service

# sanity
docker inspect $(docker compose -f compose/docker-compose.yml --env-file .env ps -q service) \
  --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -i openbao
```

---

### API documentation (OpenAPI + Swagger UI) — complete as of 2026-12-31

The service publishes its API shape via OpenAPI 3.1 at:

- `https://api.raetia.swiss/openapi.json` — raw spec, machine-readable
- `https://api.raetia.swiss/docs` — Swagger UI, human-readable, click-to-try

Both routes are public and sit outside the `X-Raetia-Key` auth layer.
The marketing site `raetia.swiss` and the new human-friendly walkthrough
at `raetia.swiss/how-it-works.html` both link to `/docs`. Reviewers at
FIWARE Smart Data Models or the Verifiable.Trade Foundation can read
the spec without a Raetia account.

All 12 operations across every public route are now annotated:

| Tag | Operation | Auth |
| --- | --- | --- |
| health | `GET /health` | public |
| tenants | `POST /v1/tenants` | X-Raetia-Key |
| tenants | `GET  /v1/tenants` | public |
| keys | `POST /v1/keys` | X-Raetia-Key |
| keys | `GET  /v1/keys` | public |
| keys | `GET  /v1/keys/{key_id}` | public |
| sign | `POST /v1/sign` | X-Raetia-Key |
| events | `GET  /v1/events` | public |
| verify | `GET  /v1/verify` | public |
| verify | `POST /v1/verify-signature` | public |
| verify | `POST /v1/verify-cert-chain` | public |
| well-known | `GET  /.well-known/raetia-ca-root.pem` | public |

Not in the document, by design:

- `/v1/demo/*` — feature-gated on `--features demo`; the production
  binary does not compile them in, so the production spec does not
  advertise them.
- `/ngsi-ld/context/*` — static JSON-LD files served over HTTP, not an
  API callers invoke in the usual CRUD sense.

Pattern for adding new routes (so future-you doesn't break this):

1. Add `#[utoipa::path(...)]` with the HTTP method, path, tag,
   request/params, and plausible response codes to the handler.
2. Add `#[derive(ToSchema)]` to each request/response struct; use
   `#[derive(IntoParams)]` on query structs.
3. For complex nested types that would cascade a dozen more derives,
   escape with `#[schema(value_type = Object)]`; the runtime shape is
   unchanged.
4. Register the handler in `crates/service/src/openapi.rs::ApiDoc`
   under `paths(...)` and any new schemas under `components.schemas(...)`.
5. Expose the module as `pub mod` in `crates/service/src/routes/mod.rs`.
6. Add the path+method check to `scripts/smoke.sh` step 15 — the CI
   smoke asserts every annotated operation is present in the published
   `/openapi.json`, so a regression surfaces loudly.

## 5. Where things live (quick reference)

| Need | Where |
| --- | --- |
| Compose file | `/opt/raetia-deploy/compose/docker-compose.yml` |
| Secrets | `/opt/raetia-deploy/.env` |
| OpenBao config | `/opt/raetia-deploy/openbao/config.hcl` |
| OpenBao scripts | `/opt/raetia-deploy/scripts/` (mounted at `/openbao/scripts` in container) |
| OpenBao service policy | `/opt/raetia-deploy/scripts/openbao-service-policy.hcl` |
| Caddy top-level | `/opt/raetia-deploy/caddy/Caddyfile` |
| Caddy per-site | `/opt/raetia-deploy/caddy/sites.d/*.caddy` |
| Demo static site | `/opt/raetia-deploy/demo-site/` (served at `/srv/demo-site` in container) |
| Raetia Root CA | `/opt/raetia-deploy/data/pki/raetia-ca-root.pem` (cert, 0644) + `.key.pem` (0400) |
| Postgres data | `/opt/raetia-deploy/compose/data/postgres/` (bind) |
| Caddy data | `/opt/raetia-deploy/compose/data/caddy{,-config,-logs}/` (bind) |
| OpenBao raft | `raetia_openbao_data` (named volume) |
| CI deploy workflow | `raetia-labs/raetia-deploy → .github/workflows/deploy.yml` |
| Deploy secrets | `DEPLOY_SSH_HOST`, `DEPLOY_SSH_USER`, `DEPLOY_SSH_KEY` in GitHub Actions |

---

## 6. Phase B → Phase C migration notes

Already captured in `ARCHITECTURE.md` and `BUILD-LOG.md`; listing here
the deploy-side items only so you know what will change under your
feet.

- Postgres splits off onto its own host or managed service.
- OpenBao moves to multi-node raft + HSM-backed unseal.
- The on-disk Root CA private key is retired — Phase C either moves
  the CA into OpenBao's PKI engine as the material source (same
  fingerprint) or lifts it to an HSM-backed CA. Either way the trust
  anchor pilots pinned stays valid; existing tenant certs keep
  validating until natural expiry.
- Caddy basic-auth gets replaced by a real OIDC proxy.
- `RAETIA_WRITE_KEY` as a shared secret retires in favour of
  per-caller mTLS + tenant JWTs.
- `/opt/raetia-deploy/data/` moves off the primary box onto a
  redundant volume.
