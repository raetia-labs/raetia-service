-- Phase B·E1a — tenant X.509 certs under the Raetia Root CA.
--
-- Every tenant key gets an X.509 certificate issued by Raetia Root CA,
-- carrying the ETSI EN 319 412-1 encoding of the tenant's identity:
--
--   Subject: CN=<legal_name>, O=<legal_name>, C=<country>,
--            2.5.4.97=LEIXG-<lei>
--
-- The cert is produced by crates/service/src/pki.rs at key creation
-- time and stored here alongside the public JWK. Verifiers can either
-- look up the public key directly (current /v1/verify-signature) or
-- consume the cert and walk the chain against configured trust anchors
-- (Phase B·E1a wiring, task #3).
--
-- cert_issuer_kind lets us distinguish today's Raetia-issued certs
-- from future vLEI-QVI-issued certs (Phase B·E3) and from externally
-- supplied material, without a schema change at that point.

ALTER TABLE keys
    ADD COLUMN cert_der          BYTEA,
    ADD COLUMN cert_pem          TEXT,
    ADD COLUMN cert_serial_hex   TEXT,
    ADD COLUMN cert_not_before   TIMESTAMPTZ,
    ADD COLUMN cert_not_after    TIMESTAMPTZ,
    ADD COLUMN cert_issuer_kind  TEXT;

-- Values we plan to use in cert_issuer_kind:
--   'raetia-root'  — issued by our self-operated Raetia Root CA (Phase B)
--   'vlei-qvi'     — issued by a GLEIF Qualified vLEI Issuer (Phase C)
--   'external'     — externally supplied / cross-signed
--
-- Enforced with a soft CHECK rather than an enum, so we can add new
-- issuer kinds without a type rewrite.
ALTER TABLE keys
    ADD CONSTRAINT keys_cert_issuer_kind_known
    CHECK (
        cert_issuer_kind IS NULL
        OR cert_issuer_kind IN ('raetia-root', 'vlei-qvi', 'external')
    );

-- Find keys whose cert is about to expire (rotation / renewal jobs).
CREATE INDEX idx_keys_cert_not_after
    ON keys (cert_not_after)
    WHERE cert_pem IS NOT NULL;
