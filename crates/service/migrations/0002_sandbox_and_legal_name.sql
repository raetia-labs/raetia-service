-- Phase B migration — two additions:
--
--   1. Sandbox-tenant support for the demo site.
--      is_sandbox:    true for per-user sandbox tenants; false for real tenants.
--      sandbox_owner: the basic-auth username whose sandbox this is.
--
--      LEI uniqueness was previously enforced in the Rust app layer only.
--      We now enforce it at the DB level (defense in depth), but relax the
--      constraint for sandboxes so each demo viewer can have their own
--      isolated sandbox bound to the same scenario LEI (Novartis, Lonza, …).
--
--   2. legal_name column on tenants.
--      Needed for X.509 cert subjects in Phase B·E1a (ETSI 319 412-1
--      encoding wants the real registered legal name, not our internal
--      `display` label). Populated from the GLEIF record at tenant
--      creation; backfilled at service startup for pre-existing tenants.

ALTER TABLE tenants
    ADD COLUMN is_sandbox     BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN sandbox_owner  TEXT,
    ADD COLUMN legal_name     TEXT NOT NULL DEFAULT '';

-- A sandbox always has an owner; a real tenant never does.
ALTER TABLE tenants
    ADD CONSTRAINT tenants_sandbox_owner_consistency
    CHECK (
        (is_sandbox = TRUE  AND sandbox_owner IS NOT NULL) OR
        (is_sandbox = FALSE AND sandbox_owner IS NULL)
    );

-- Real tenants: one row per GLEIF LEI.
CREATE UNIQUE INDEX uq_tenants_vlei_real
    ON tenants (v_lei)
    WHERE v_lei IS NOT NULL AND is_sandbox = FALSE;

-- Real tenants: one row per OpenCorporates P-LEI.
CREATE UNIQUE INDEX uq_tenants_plei_real
    ON tenants (p_lei)
    WHERE p_lei IS NOT NULL AND is_sandbox = FALSE;

-- Sandboxes: at most one sandbox per (owner, v_lei) pair.
-- A given demo user gets one "Novartis sandbox", not fifty.
CREATE UNIQUE INDEX uq_tenants_sandbox_owner_vlei
    ON tenants (sandbox_owner, v_lei)
    WHERE is_sandbox = TRUE AND v_lei IS NOT NULL;

-- Find all sandboxes belonging to a user — reset flow, housekeeping.
CREATE INDEX idx_tenants_sandbox_owner
    ON tenants (sandbox_owner)
    WHERE is_sandbox = TRUE;
