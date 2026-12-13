-- Raetia Service — initial schema.
-- Tenants, keys, events (hash-chained), delegations.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Tenants: an app-provider's customer inside Raetia.
CREATE TABLE tenants (
    tenant_id   UUID PRIMARY KEY,
    p_lei       TEXT,                                -- OpenCorporates P-LEI (nullable until bound)
    v_lei       TEXT,                                -- GLEIF vLEI (optional, Phase B)
    display     TEXT NOT NULL,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_tenants_plei ON tenants(p_lei) WHERE p_lei IS NOT NULL;

-- Keys: live inside OpenBao; this table holds metadata and the OpenBao reference.
CREATE TABLE keys (
    key_id       UUID PRIMARY KEY,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    openbao_ref  TEXT NOT NULL,                      -- e.g. "transit/keys/tenant-<uuid>/<key-uuid>"
    kty          TEXT NOT NULL,                      -- "ed25519" | "ecdsa-p256" | "rsa-3072"
    purpose      TEXT NOT NULL,                      -- "sign" | "wrap" | "attest"
    status       TEXT NOT NULL DEFAULT 'active',     -- active | rotating | revoked
    prev_key_id  UUID REFERENCES keys(key_id),       -- rotation predecessor
    public_jwk   JSONB,                              -- pulled from OpenBao for convenience
    metadata     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_keys_tenant ON keys(tenant_id);

-- Delegations: KERI/ACDC delegation credentials (scope · expiry · revocation).
CREATE TABLE delegations (
    delegation_id  UUID PRIMARY KEY,
    tenant_id      UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    delegator      TEXT NOT NULL,                    -- authorising subject (often a P-LEI-bound identity)
    delegate       TEXT NOT NULL,                    -- agent / workload identifier
    scope          JSONB NOT NULL,                   -- {"keys":["kid-..."],"ops":["sign"]}
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ,
    acdc           JSONB NOT NULL,                   -- the full signed ACDC
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_delegations_tenant ON delegations(tenant_id);
CREATE INDEX idx_delegations_delegate ON delegations(delegate);

-- Events: one row per mutating operation. Hash-chained.
--   hash = sha256(prev_hash || canonical_json(event))
-- The first event in each tenant uses a zero prev_hash.
CREATE TABLE events (
    seq         BIGSERIAL PRIMARY KEY,               -- global monotonic sequence
    tenant_id   UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    actor       TEXT NOT NULL,
    authority   TEXT,
    action      TEXT NOT NULL,
    object      TEXT NOT NULL,
    version     INT NOT NULL,
    time        TIMESTAMPTZ NOT NULL DEFAULT now(),
    key_ref     TEXT,
    policy      TEXT,
    result      TEXT NOT NULL,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash   BYTEA NOT NULL,                      -- 32 bytes; previous event's hash
    hash        BYTEA NOT NULL                       -- 32 bytes; sha256(prev_hash || canonical(event))
);

CREATE INDEX idx_events_tenant_seq ON events(tenant_id, seq);
CREATE INDEX idx_events_time ON events(time DESC);
