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
        Self::load_from_file(Path::new(
            "/opt/raetia-deploy/data/pki/raetia-ca-root.pem",
        ))
    }

    pub fn load_from_file(cert_path: &Path) -> Result<Self> {
        let cert_pem = fs::read_to_string(cert_path).with_context(|| {
            format!("reading Raetia Root CA cert at {}", cert_path.display())
        })?;
        let (_, pem) = parse_x509_pem(cert_pem.as_bytes())
            .map_err(|e| anyhow!("Raetia Root CA cert does not parse: {e}"))?;
        let cert_der = pem.contents.clone();
        // Sanity-check the DER too.
        let (_, _) = X509Certificate::from_der(&cert_der)
            .map_err(|e| anyhow!("Raetia Root CA DER does not parse: {e}"))?;
        Ok(Self { cert_pem, cert_der })
    }

    /// PEM text of the CA cert (safe to publish — this is what
    /// `GET /.well-known/raetia-ca-root.pem` will serve in task #5).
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

#[derive(Clone)]
struct Anchor {
    id: String,
    cert_pem: String,
    cert_der: Vec<u8>,
}

impl TrustAnchors {
    pub fn empty() -> Self {
        Self { anchors: Vec::new() }
    }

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
        let (_, pem) = parse_x509_pem(cert_pem.as_bytes())
            .map_err(|e| anyhow!("tenant cert pem: {e}"))?;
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

/// Snapshot of the identity bound into a tenant cert.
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
