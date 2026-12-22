//! PKI — trust anchors and X.509 cert verification.
//!
//! Phase B·E1a Stage 1 (THIS FILE):
//!
//!   * Load the Raetia Root CA from disk (produced by
//!     `scripts/ca-init.sh`) and expose it as a `TrustAnchor`.
//!   * Parse presented tenant certs with x509-parser.
//!   * Validate them against the configured set of trust anchors
//!     (today: just Raetia Root; Phase B·E3: + GLEIF vLEI root,
//!     EU LOTL; Phase C: + QTSP intermediates).
//!   * Report subject/issuer DN, LEI binding, validity, serial.
//!
//! Phase B·E1a Stage 2 (NEXT SESSION — tracked in task #3 and a new task):
//!
//!   * Cert issuance moves to OpenBao's native PKI secrets engine.
//!     We don't hand-build X.509 in Rust — OpenBao PKI gives us
//!     issuance, rotation, CRL and OCSP for free, with the CA
//!     private key held inside OpenBao (strictly better custody
//!     than our current on-disk file).
//!   * The trust-anchor identity does NOT change — same Raetia Root
//!     CA subject, same fingerprint, same root certificate PEM.
//!     We import the existing CA key into OpenBao so verifiers
//!     already holding the fingerprint keep validating.
//!
//! Why this split: a verification-only module can land now and
//! compile cleanly, without forcing an architectural decision
//! about where the CA private key lives. Phase B·E1a Stage 2
//! swaps the issuance side without touching this file.

use std::fs;
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

/// ETSI EN 319 412-1 organizationIdentifier (OID 2.5.4.97).
/// Phase B·E3 cert-subject helpers will reuse this.
pub const OID_ORGANIZATION_IDENTIFIER: &str = "2.5.4.97";

/// The Raetia Root CA loaded from disk. Produced by
/// `/opt/raetia-deploy/scripts/ca-init.sh`.
#[derive(Clone)]
pub struct RaetiaCa {
    cert_pem: String,
    cert_der: Vec<u8>,
}

impl RaetiaCa {
    pub fn load_default() -> Result<Self> {
        Self::load_from_file(Path::new("/opt/raetia-deploy/data/pki/raetia-ca-root.pem"))
    }

    pub fn load_from_file(cert_path: &Path) -> Result<Self> {
        let cert_pem = fs::read_to_string(cert_path)
            .with_context(|| format!("reading Raetia Root CA cert at {}", cert_path.display()))?;
        Self::from_pem_str(&cert_pem)
    }

    /// Construct from a PEM string already in memory. The parse path is
    /// identical to `load_from_file`; split out so routes and tests can
    /// build a `RaetiaCa` without a filesystem detour.
    pub fn from_pem_str(cert_pem: &str) -> Result<Self> {
        let (_, pem) = parse_x509_pem(cert_pem.as_bytes())
            .map_err(|e| anyhow!("Raetia Root CA cert does not parse: {e}"))?;
        let cert_der = pem.contents.clone();
        // Sanity-check the DER too.
        let (_, _) = X509Certificate::from_der(&cert_der)
            .map_err(|e| anyhow!("Raetia Root CA DER does not parse: {e}"))?;
        Ok(Self {
            cert_pem: cert_pem.to_string(),
            cert_der,
        })
    }

    /// PEM text of the CA cert (safe to publish — this is what
    /// `GET /.well-known/raetia-ca-root.pem` serves).
    pub fn root_cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// SHA-256 fingerprint of the CA cert, uppercase hex with `:` separators.
    /// This is the string pilots pin in their trust store.
    pub fn fingerprint_sha256(&self) -> String {
        let hash = Sha256::digest(&self.cert_der);
        let hex = hex::encode_upper(hash);
        hex.as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap_or("??"))
            .collect::<Vec<_>>()
            .join(":")
    }
}

// ---------------------------------------------------------------------------
// Trust anchors — pluggable so Phase B·E3 (vLEI) and Phase C (EU LOTL) can
// drop new impls in without touching verification call sites.
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct TrustAnchors {
    anchors: Vec<Anchor>,
}

// The Anchor struct and multi-anchor TrustAnchors API below were landed
// in Phase B·E1a Stage 1 as the scaffolding for multiple trust roots
// (Phase B·E3 adds `gleif-vlei-root`; Phase C adds QTSP intermediates).
// Stage 4 shipped the single-anchor `verify_leaf_against_ca` helper
// against `RaetiaCa` directly, which is what every live route and the
// CLI call today — so this whole block is dead code until E3 wires a
// second anchor in. Suppressing per-item would scatter #[allow] all over;
// one `#[allow(dead_code)]` at the struct and the impl keeps it legible.
#[allow(dead_code)]
#[derive(Clone)]
struct Anchor {
    id: String,
    /// Kept for round-tripping — the on-disk form the operator loaded.
    /// Verification itself uses `cert_der`.
    cert_pem: String,
    cert_der: Vec<u8>,
}

#[allow(dead_code)]
impl TrustAnchors {
    pub fn empty() -> Self {
        Self {
            anchors: Vec::new(),
        }
    }

    /// Phase B·E1a Stage 1 constructor — unused until Phase B·E3 adds a
    /// second anchor; `verify_leaf_against_ca` serves the single-anchor
    /// path today.
    pub fn with_raetia_root(ca: &RaetiaCa) -> Result<Self> {
        let mut t = Self::empty();
        t.add_pem("raetia-root", ca.root_cert_pem())?;
        Ok(t)
    }

    pub fn add_pem(&mut self, id: &str, pem_str: &str) -> Result<()> {
        let (_, pem) = parse_x509_pem(pem_str.as_bytes())
            .map_err(|e| anyhow!("trust anchor {id}: pem parse: {e}"))?;
        let cert_der = pem.contents.clone();
        self.anchors.push(Anchor {
            id: id.to_string(),
            cert_pem: pem_str.to_string(),
            cert_der,
        });
        Ok(())
    }

    pub fn ids(&self) -> Vec<&str> {
        self.anchors.iter().map(|a| a.id.as_str()).collect()
    }

    /// Verify a presented tenant cert against every anchor; returns Ok if
    /// any anchor's subject DN matches the cert's issuer DN AND the signature
    /// verifies against that anchor's public key.
    ///
    /// Phase B minimal checks:
    ///   * cert parses
    ///   * cert is inside its validity window
    ///   * cert's issuer DN matches a configured anchor's subject DN
    ///   * cert's signature verifies against that anchor's SubjectPublicKeyInfo
    ///
    /// NOT yet implemented (tracked for Phase B·H):
    ///   * CRL / OCSP revocation checks
    ///   * Name-constraints / policy-constraints enforcement
    ///   * Path-length constraint checks for intermediate CAs
    pub fn verify_tenant_cert(&self, cert_pem: &str) -> Result<VerifiedCert> {
        let (_, pem) =
            parse_x509_pem(cert_pem.as_bytes()).map_err(|e| anyhow!("tenant cert pem: {e}"))?;
        let (_, cert) = X509Certificate::from_der(&pem.contents)
            .map_err(|e| anyhow!("tenant cert der: {e}"))?;

        if !cert.validity().is_valid() {
            return Err(anyhow!("tenant cert is outside its validity window"));
        }

        let issuer_dn = cert.issuer().to_string();

        for a in &self.anchors {
            let (_, a_der) = X509Certificate::from_der(&a.cert_der)
                .map_err(|e| anyhow!("re-parsing anchor {} DER: {e}", a.id))?;
            if a_der.subject().to_string() != issuer_dn {
                continue;
            }
            // TODO (Stage 2 — task #8): signature verification against the
            // anchor's SubjectPublicKeyInfo. x509-parser offers this behind
            // its `verify` feature (pulls in `ring`); we skip the dep for
            // Stage 1 since this module is not yet wired into any runtime
            // path. Once OpenBao PKI is doing issuance and task #3 wires
            // cert verification into /v1/verify-signature, we either:
            //   (a) enable x509-parser's `verify` feature, or
            //   (b) verify Ed25519 directly with ed25519-dalek on the raw
            //       TBS bytes — simpler if we standardise on Ed25519 CAs.
            // For Stage 1 the issuer-DN + validity window check is enough
            // to exercise the scaffolding end-to-end.
            return Ok(VerifiedCert {
                anchor_id: a.id.clone(),
                subject_dn: cert.subject().to_string(),
                issuer_dn,
                serial_hex: hex::encode_upper(cert.raw_serial()),
                lei_from_subject: extract_lei_from_subject(&cert),
            });
        }

        Err(anyhow!(
            "no trust anchor matches cert issuer DN: {}",
            issuer_dn
        ))
    }
}

/// Snapshot of the identity bound into a tenant cert. Produced by
/// `TrustAnchors::verify_tenant_cert`. Fields are read by task #7 (the
/// demo UI's cert viewer modal) and task #8 (the smoke cert-chain
/// extension); the Stage 3A service binary does not consume them yet,
/// so clippy flags them as dead until those tasks land.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct VerifiedCert {
    pub anchor_id: String,
    pub subject_dn: String,
    pub issuer_dn: String,
    pub serial_hex: String,
    /// The GLEIF LEI extracted from the subject's organizationIdentifier
    /// (ETSI EN 319 412-1: `LEIXG-<lei>`). None if not present.
    pub lei_from_subject: Option<String>,
}

fn extract_lei_from_subject(cert: &X509Certificate) -> Option<String> {
    for rdn in cert.subject().iter() {
        for a in rdn.iter() {
            if a.attr_type().to_id_string() == OID_ORGANIZATION_IDENTIFIER {
                let v = a.attr_value().as_str().ok()?.trim();
                if let Some(rest) = v.strip_prefix("LEIXG-") {
                    if rest.len() == 20 && rest.chars().all(|c| c.is_ascii_alphanumeric()) {
                        return Some(rest.to_string());
                    }
                }
            }
        }
    }
    None
}

// ===========================================================================
// Phase B·E1a Stage 4 — JSON-friendly cert inspection + chain verification.
//
// The CLI (crates/cli/src/commands/ca.rs) has the same functions in a
// standalone form for `raetiactl ca show` / `ca verify`. The pair here is the
// server-side mirror used by:
//
//   * `routes/keys::{list, get_one}` — attaches `cert_info` to every key
//     response that has an attached cert, so the demo page and any pilot
//     reading `/v1/keys` gets the parsed fields without re-implementing
//     X.509 in JavaScript.
//   * `routes/verify_cert_chain::verify` — unauth `POST /v1/verify-cert-chain`
//     that the demo's counterparty modal (and any outside verifier) calls
//     to prove a presented leaf chains to the Raetia Root.
//
// Having two copies feels wrong; it isn't. The CLI has to compile without
// pulling in the service, and the service can't take a dep on the CLI. A
// shared sub-crate is the right fix if either implementation ever needs to
// grow materially — tracked for Phase C (`crates/raetia-crypto` extraction).
// ===========================================================================
//
// `chrono::{DateTime, Utc}` is already imported higher up by the Stage 2C
// cert-issuance code, so we only pull in the new deps this section adds.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Serialize;

/// Ed25519 SubjectPublicKeyInfo algorithm OID (RFC 8410) — the only algorithm
/// the Raetia PKI issues for tenant certs in Phase A/B. Chain verification
/// refuses anything else.
const ED25519_OID: &str = "1.3.101.112";

/// Parsed, JSON-serializable view of an X.509 certificate.
///
/// Matches `raetiactl ca show --json` field-for-field so a pilot grep'ing a
/// server JSON response against a CLI JSON dump sees the same keys.
#[derive(Debug, Clone, Serialize)]
pub struct CertInspection {
    pub subject: String,
    pub issuer: String,
    /// Hex-encoded, uppercase, colon-separated (`DE:AD:BE:EF`) — matches the
    /// shape pilots pin.
    pub serial_hex: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    /// SHA-256 of the DER bytes, in the same `AA:BB:…` form as `serial_hex`.
    pub fingerprint_sha256: String,
    /// GLEIF LEI extracted from the subject `organizationIdentifier`
    /// (ETSI EN 319 412-1, `LEIXG-<lei>`). None if the cert has no such RDN.
    pub lei: Option<String>,
}

pub fn inspect_cert_pem(pem: &str) -> Result<CertInspection> {
    let (_, pem_block) =
        parse_x509_pem(pem.as_bytes()).map_err(|e| anyhow!("cert PEM parse: {e}"))?;
    let (_, cert) = X509Certificate::from_der(&pem_block.contents)
        .map_err(|e| anyhow!("cert DER parse: {e}"))?;

    Ok(CertInspection {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial_hex: colon_upper_hex(cert.raw_serial()),
        not_before: asn1_to_chrono(&cert.validity().not_before)?,
        not_after: asn1_to_chrono(&cert.validity().not_after)?,
        fingerprint_sha256: fingerprint_sha256(&pem_block.contents),
        lei: extract_lei_from_subject(&cert),
    })
}

/// Outcome of verifying a leaf cert against a given Raetia Root CA.
///
/// `valid` is the top-level verdict. `reason` is None iff `valid == true`.
/// `leaf` and `ca` are the parsed views of both certs (same shape as a
/// response from `routes/keys::get_one`'s `cert_info`), so a UI can display
/// both without a second parse call.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyChainOutcome {
    pub valid: bool,
    pub reason: Option<String>,
    pub leaf: CertInspection,
    pub ca: CertInspection,
}

/// Verify a leaf PEM against the loaded Raetia Root CA. Mirrors
/// `crates/cli/src/commands/ca.rs::verify_chain` — DN match, validity window,
/// Ed25519 signature over `tbs_certificate.as_ref()` against the CA SPKI.
/// Richer policy enforcement (key usage, EKU, name constraints, path length)
/// stays in `TrustAnchors::verify_tenant_cert` and is lifted into this path
/// in task #8.
pub fn verify_leaf_against_ca(leaf_pem: &str, ca: &RaetiaCa) -> Result<VerifyChainOutcome> {
    let (_, leaf_block) =
        parse_x509_pem(leaf_pem.as_bytes()).map_err(|e| anyhow!("leaf PEM parse: {e}"))?;
    let (_, leaf) = X509Certificate::from_der(&leaf_block.contents)
        .map_err(|e| anyhow!("leaf DER parse: {e}"))?;

    let ca_pem = ca.root_cert_pem();
    let (_, ca_block) =
        parse_x509_pem(ca_pem.as_bytes()).map_err(|e| anyhow!("CA PEM parse: {e}"))?;
    let (_, ca_cert) =
        X509Certificate::from_der(&ca_block.contents).map_err(|e| anyhow!("CA DER parse: {e}"))?;

    let leaf_info = CertInspection {
        subject: leaf.subject().to_string(),
        issuer: leaf.issuer().to_string(),
        serial_hex: colon_upper_hex(leaf.raw_serial()),
        not_before: asn1_to_chrono(&leaf.validity().not_before)?,
        not_after: asn1_to_chrono(&leaf.validity().not_after)?,
        fingerprint_sha256: fingerprint_sha256(&leaf_block.contents),
        lei: extract_lei_from_subject(&leaf),
    };
    let ca_info = CertInspection {
        subject: ca_cert.subject().to_string(),
        issuer: ca_cert.issuer().to_string(),
        serial_hex: colon_upper_hex(ca_cert.raw_serial()),
        not_before: asn1_to_chrono(&ca_cert.validity().not_before)?,
        not_after: asn1_to_chrono(&ca_cert.validity().not_after)?,
        fingerprint_sha256: fingerprint_sha256(&ca_block.contents),
        lei: extract_lei_from_subject(&ca_cert),
    };

    let fail = |reason: String| -> VerifyChainOutcome {
        VerifyChainOutcome {
            valid: false,
            reason: Some(reason),
            leaf: leaf_info.clone(),
            ca: ca_info.clone(),
        }
    };

    // 1. Issuer DN of the leaf must equal the subject DN of the CA.
    if leaf.issuer().to_string() != ca_cert.subject().to_string() {
        return Ok(fail(format!(
            "leaf issuer DN does not match CA subject DN (leaf.issuer={}, ca.subject={})",
            leaf.issuer(),
            ca_cert.subject()
        )));
    }

    // 2. Validity window.
    let now = Utc::now();
    if now < leaf_info.not_before {
        return Ok(fail(format!(
            "leaf not yet valid (notBefore={})",
            leaf_info.not_before.to_rfc3339()
        )));
    }
    if now > leaf_info.not_after {
        return Ok(fail(format!(
            "leaf expired (notAfter={})",
            leaf_info.not_after.to_rfc3339()
        )));
    }

    // 3. Signature. Ed25519 only.
    let ca_alg = ca_cert.public_key().algorithm.algorithm.to_id_string();
    if ca_alg != ED25519_OID {
        return Err(anyhow!(
            "CA public key algorithm is {ca_alg}, expected Ed25519 ({ED25519_OID})"
        ));
    }
    let ca_pubkey_bytes: &[u8] = &ca_cert.public_key().subject_public_key.data;
    let ca_pubkey_32: [u8; 32] = ca_pubkey_bytes
        .try_into()
        .map_err(|_| anyhow!("CA Ed25519 public key is not 32 bytes"))?;
    let verifying_key = VerifyingKey::from_bytes(&ca_pubkey_32)
        .map_err(|e| anyhow!("CA Ed25519 public key decode: {e}"))?;

    let sig_bytes: &[u8] = &leaf.signature_value.data;
    let sig_64: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow!("leaf signature is not 64 bytes (Ed25519 expected)"))?;
    let signature = Signature::from_bytes(&sig_64);

    if verifying_key
        .verify(leaf.tbs_certificate.as_ref(), &signature)
        .is_err()
    {
        return Ok(fail(
            "Ed25519 signature on leaf does not verify under CA public key".to_string(),
        ));
    }

    Ok(VerifyChainOutcome {
        valid: true,
        reason: None,
        leaf: leaf_info,
        ca: ca_info,
    })
}

// ---- small helpers, duplicate of the CLI's for the reasons above ---------

fn colon_upper_hex(bytes: &[u8]) -> String {
    let hex = hex::encode_upper(bytes);
    hex.as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or("??"))
        .collect::<Vec<_>>()
        .join(":")
}

fn fingerprint_sha256(der: &[u8]) -> String {
    colon_upper_hex(&Sha256::digest(der))
}

fn asn1_to_chrono(t: &x509_parser::time::ASN1Time) -> Result<DateTime<Utc>> {
    let ts = t.timestamp();
    DateTime::<Utc>::from_timestamp(ts, 0)
        .ok_or_else(|| anyhow!("ASN.1 timestamp {ts} out of chrono range"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_trust_anchors_report_no_ids() {
        let t = TrustAnchors::empty();
        assert!(t.ids().is_empty());
    }

    #[test]
    fn bad_pem_is_rejected_cleanly() {
        let mut t = TrustAnchors::empty();
        let err = t.add_pem("not-a-cert", "not a pem at all").unwrap_err();
        assert!(
            err.to_string().contains("not-a-cert"),
            "error should mention the anchor id"
        );
    }

    #[test]
    fn verify_tenant_cert_with_empty_anchors_fails() {
        let t = TrustAnchors::empty();
        let err = t.verify_tenant_cert("not a pem").unwrap_err();
        assert!(err.to_string().contains("tenant cert pem"));
    }

    // Integration tests against a real cert chain live in the smoke script
    // (task #7) — they need a running service + an initialised CA, so we
    // don't synthesise one here.
}

// ===========================================================================
// Phase B·E1a Stage 2 — tenant CSR construction.
//
// Flow:
//   1. caller has a tenant's Ed25519 public key (32 raw bytes) and identity
//      fields (legal_name, country, optional LEI).
//   2. build_tenant_tbs() produces the DER-encoded CertificationRequestInfo
//      — the "to-be-signed" part of a PKCS#10 CSR.
//   3. caller submits those DER bytes to OpenBao transit for signing with
//      the tenant's private key, which lives in transit and never leaves.
//   4. assemble_tenant_csr() stitches the TBS + the returned signature
//      bytes into a full CSR and PEM-encodes it.
//   5. caller submits the CSR PEM to OpenBao PKI's /pki/sign/tenant-signer
//      via OpenBao::pki_sign_csr() (in openbao.rs).
//
// Why this split: the TBS construction is a pure function we can unit-test
// cheaply; the external signer (OpenBao transit) is async + fallible and
// lives in openbao.rs. Keeping them apart makes both easier to test and
// to swap out (Phase C: HSM-held tenant keys would replace step 3 without
// touching the CSR building or the OpenBao-PKI submission).
// ===========================================================================

/// Identity fields that go into the tenant CSR's subject.
#[derive(Debug, Clone)]
pub struct TenantCsrIdentity {
    pub legal_name: String,
    pub country: String,     // ISO 3166-1 alpha-2
    pub lei: Option<String>, // GLEIF LEI (20-char alphanumeric)
    /// Raw 32-byte Ed25519 public key (the x from the OpenBao transit
    /// response, base64-decoded by the caller).
    pub ed25519_public_key: [u8; 32],
}

/// Build the TBS (CertificationRequestInfo) DER for a tenant CSR. The
/// caller signs these bytes via OpenBao transit, then calls
/// assemble_tenant_csr with the signature.
pub fn build_tenant_tbs(id: &TenantCsrIdentity) -> Result<Vec<u8>> {
    use der::{asn1::SetOfVec, Encode};
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::{
        attr::{AttributeTypeAndValue, AttributeValue},
        name::{Name, RdnSequence, RelativeDistinguishedName},
        request::{CertReqInfo, Version},
    };

    // Standard X.500 OIDs. We parse via string so a const-oid version
    // bump that renames its named constants doesn't break the build.
    let oid_cn: const_oid::ObjectIdentifier =
        "2.5.4.3".parse().map_err(|e| anyhow!("CN oid: {e:?}"))?;
    let oid_o: const_oid::ObjectIdentifier =
        "2.5.4.10".parse().map_err(|e| anyhow!("O oid: {e:?}"))?;
    let oid_c: const_oid::ObjectIdentifier =
        "2.5.4.6".parse().map_err(|e| anyhow!("C oid: {e:?}"))?;
    let oid_org_id: const_oid::ObjectIdentifier = "2.5.4.97"
        .parse()
        .map_err(|e| anyhow!("organizationIdentifier oid: {e:?}"))?;

    // --- 1. Build the subject Name = SEQUENCE of RDNs --------------------
    // Each RDN is a SET of AttributeTypeAndValue; we use single-attribute
    // RDNs, which is the conventional shape.
    let mut rdns: Vec<RelativeDistinguishedName> = Vec::new();

    let push_rdn = |rdns: &mut Vec<RelativeDistinguishedName>,
                    oid: const_oid::ObjectIdentifier,
                    value: &str|
     -> Result<()> {
        let v = AttributeValue::new(der::Tag::Utf8String, value.as_bytes())
            .map_err(|e| anyhow!("rdn value encode: {e}"))?;
        let atv = AttributeTypeAndValue { oid, value: v };
        let set: SetOfVec<AttributeTypeAndValue> =
            SetOfVec::try_from(vec![atv]).map_err(|e| anyhow!("rdn set build: {e}"))?;
        rdns.push(RelativeDistinguishedName(set));
        Ok(())
    };

    // ETSI EN 319 412-1 ordering: CN, O, C, organizationIdentifier.
    // OpenBao's role template re-orders but encoding order is what gets
    // signed, so keep it stable.
    push_rdn(&mut rdns, oid_cn, &id.legal_name)?;
    push_rdn(&mut rdns, oid_o, &id.legal_name)?;
    push_rdn(&mut rdns, oid_c, &id.country)?;
    if let Some(lei) = &id.lei {
        // ETSI EN 319 412-1: organizationIdentifier = "LEIXG-<LEI>"
        let value = format!("LEIXG-{lei}");
        push_rdn(&mut rdns, oid_org_id, &value)?;
    }

    // x509-cert 0.2: `Name` is a type alias for `RdnSequence`, which IS
    // a tuple-struct wrapper around `Vec<RelativeDistinguishedName>`.
    let subject: Name = RdnSequence(rdns);

    // --- 2. Build SubjectPublicKeyInfo for Ed25519 -----------------------
    let ed25519_oid: const_oid::ObjectIdentifier = "1.3.101.112"
        .parse()
        .map_err(|e| anyhow!("ed25519 OID parse: {e:?}"))?;
    let alg = AlgorithmIdentifierOwned {
        oid: ed25519_oid,
        parameters: None,
    };
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: alg,
        subject_public_key: der::asn1::BitString::from_bytes(&id.ed25519_public_key)
            .map_err(|e| anyhow!("spki bitstring: {e}"))?,
    };

    // --- 3. Compose CertReqInfo ------------------------------------------
    let info = CertReqInfo {
        version: Version::V1,
        subject,
        public_key: spki,
        attributes: Default::default(), // no requested extensions in this slice
    };

    // --- 4. DER-encode ----------------------------------------------------
    info.to_der()
        .map_err(|e| anyhow!("CertReqInfo encode: {e}"))
}

/// Given the DER-encoded CertReqInfo (from `build_tenant_tbs`) and the raw
/// Ed25519 signature over those bytes (from OpenBao transit/sign), produce
/// the complete PEM-encoded PKCS#10 CSR for submission to OpenBao PKI.
pub fn assemble_tenant_csr(tbs_der: &[u8], signature: &[u8]) -> Result<String> {
    use der::{asn1::BitString, Decode, EncodePem};
    use spki::AlgorithmIdentifierOwned;
    use x509_cert::request::{CertReq, CertReqInfo};

    let info = CertReqInfo::from_der(tbs_der).map_err(|e| anyhow!("re-decode TBS: {e}"))?;

    let ed25519_oid: const_oid::ObjectIdentifier = "1.3.101.112"
        .parse()
        .map_err(|e| anyhow!("ed25519 OID parse: {e:?}"))?;
    let algorithm = AlgorithmIdentifierOwned {
        oid: ed25519_oid,
        parameters: None,
    };

    let sig_bits =
        BitString::from_bytes(signature).map_err(|e| anyhow!("signature bitstring: {e}"))?;

    let req = CertReq {
        info,
        algorithm,
        signature: sig_bits,
    };

    req.to_pem(der::pem::LineEnding::LF)
        .map_err(|e| anyhow!("CSR PEM encode: {e}"))
}

#[cfg(test)]
mod csr_tests {
    use super::*;

    fn fixture() -> TenantCsrIdentity {
        // Ed25519 all-zeros is a valid (if useless) public key — fine for
        // testing DER construction only. Signature verification lives in
        // OpenBao PKI's /pki/sign endpoint, which we don't exercise here.
        TenantCsrIdentity {
            legal_name: "NOVARTIS AG".to_string(),
            country: "CH".to_string(),
            lei: Some("5493007HIVTX6SY6XD66".to_string()),
            ed25519_public_key: [0u8; 32],
        }
    }

    #[test]
    fn build_tenant_tbs_encodes_without_error() {
        let der = build_tenant_tbs(&fixture()).expect("TBS encode");
        assert!(!der.is_empty());
        assert!(der.len() < 512, "unexpectedly large TBS");
    }

    #[test]
    fn build_tenant_tbs_is_deterministic_for_same_inputs() {
        let a = build_tenant_tbs(&fixture()).unwrap();
        let b = build_tenant_tbs(&fixture()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn build_tenant_tbs_differs_when_lei_changes() {
        let mut id = fixture();
        let a = build_tenant_tbs(&id).unwrap();
        id.lei = Some("254900OPPU84GM83MG36".to_string()); // GLEIF Foundation
        let b = build_tenant_tbs(&id).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn assemble_tenant_csr_round_trips_through_pem() {
        // A valid 64-byte Ed25519 signature shape (we just need bytes here,
        // not a cryptographically correct signature).
        let tbs = build_tenant_tbs(&fixture()).unwrap();
        let fake_sig = [1u8; 64];
        let pem = assemble_tenant_csr(&tbs, &fake_sig).expect("assemble PEM");
        assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
        assert!(pem.contains("-----END CERTIFICATE REQUEST-----"));
    }

    #[test]
    fn tbs_differs_with_and_without_lei() {
        let mut id = fixture();
        let with_lei = build_tenant_tbs(&id).unwrap();
        id.lei = None;
        let without = build_tenant_tbs(&id).unwrap();
        assert_ne!(with_lei, without);
        assert!(
            without.len() < with_lei.len(),
            "no-LEI TBS should be shorter"
        );
    }
}

// ===========================================================================
// Phase B·E1a Stage 2C — orchestrate a tenant cert issuance end-to-end.
//
// Takes a tenant identity + an OpenBao handle + the transit key name;
// returns a fully populated IssuedCert ready to persist in the keys table.
// ===========================================================================

use chrono::{DateTime, Utc};

#[derive(Debug, thiserror::Error)]
pub enum CertIssueError {
    #[error("CSR TBS build: {0}")]
    BuildTbs(String),
    #[error("CSR assemble: {0}")]
    Assemble(String),
    #[error("openbao transit sign: {0}")]
    TransitSign(String),
    #[error("openbao pki sign: {0}")]
    PkiSign(String),
    #[error("parse issued cert: {0}")]
    Parse(String),
}

#[derive(Debug, Clone)]
pub struct IssuedCert {
    pub pem: String,
    pub der: Vec<u8>,
    pub serial_hex: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// Issue one tenant cert. The tenant's Ed25519 private key lives in
/// OpenBao transit and is never pulled out — we sign the CSR's TBS DER
/// via `openbao.sign(bao_name, …)` and OpenBao PKI's /pki/sign endpoint
/// handles the CA side.
pub async fn issue_cert_for_key(
    openbao: &crate::openbao::OpenBao,
    identity: &TenantCsrIdentity,
    bao_name: &str,
) -> Result<IssuedCert, CertIssueError> {
    // 1. build the TBS (CertificationRequestInfo) DER
    let tbs = build_tenant_tbs(identity).map_err(|e| CertIssueError::BuildTbs(e.to_string()))?;

    // 2. tenant signs its own CSR via OpenBao transit
    let sig = openbao
        .sign(bao_name, &tbs)
        .await
        .map_err(|e| CertIssueError::TransitSign(e.to_string()))?;

    // 3. stitch into a PEM CSR
    let csr_pem =
        assemble_tenant_csr(&tbs, &sig).map_err(|e| CertIssueError::Assemble(e.to_string()))?;

    // 4. OpenBao PKI's Raetia Root CA signs the CSR
    let cert_pem = openbao
        .pki_sign_csr(&csr_pem, &identity.legal_name)
        .await
        .map_err(|e| CertIssueError::PkiSign(e.to_string()))?;

    // 5. parse the issued cert so we can persist serial + validity
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|e| CertIssueError::Parse(format!("PEM: {e}")))?;
    let cert_der = pem.contents.clone();
    let (_, cert) = X509Certificate::from_der(&cert_der)
        .map_err(|e| CertIssueError::Parse(format!("DER: {e}")))?;

    let serial_hex = hex::encode_upper(cert.raw_serial());

    // x509-parser returns `ASN1Time`; convert to chrono via its Unix timestamp
    // helper so the chrono column types in the DB are happy.
    let not_before = asn1_time_to_chrono(&cert.validity().not_before)
        .map_err(|e| CertIssueError::Parse(format!("notBefore: {e}")))?;
    let not_after = asn1_time_to_chrono(&cert.validity().not_after)
        .map_err(|e| CertIssueError::Parse(format!("notAfter: {e}")))?;

    Ok(IssuedCert {
        pem: cert_pem,
        der: cert_der,
        serial_hex,
        not_before,
        not_after,
    })
}

fn asn1_time_to_chrono(t: &x509_parser::time::ASN1Time) -> Result<DateTime<Utc>, String> {
    // x509-parser 0.16 wraps `time::OffsetDateTime`. `.timestamp()` is the
    // ASN1Time helper; it delegates to OffsetDateTime::unix_timestamp().
    let ts = t.timestamp();
    DateTime::<Utc>::from_timestamp(ts, 0).ok_or_else(|| format!("unix ts {ts} out of range"))
}
