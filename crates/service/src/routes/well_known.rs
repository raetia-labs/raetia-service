//! Public trust-anchor discovery.
//!
//! `GET /.well-known/raetia-ca-root.pem` serves the Raetia Root CA
//! certificate in PEM form. Public, unauthenticated, cacheable. This is
//! the URL the AIA/CDP extensions on tenant certs point at (see
//! `raetia-deploy/scripts/openbao-pki-init.sh`), and the URL
//! `raetiactl ca show` / `raetiactl verify --cert-file` fetch when the
//! caller does not supply a `--ca-file` locally.
//!
//! Source of truth: the `RaetiaCa` loaded once at startup from
//! `config.ca_cert_path` (defaults to the on-VPS path produced by
//! `scripts/ca-init.sh`). If the on-disk file was missing at startup,
//! this endpoint returns 503 — the service is up, but it cannot vouch
//! for a trust anchor it does not hold. Verifiers should treat 503 here
//! as a hard failure of their trust-establishment step.
//!
//! The `X-Raetia-CA-Fingerprint-SHA256` response header carries the
//! same SHA-256 fingerprint the CA bundle has, in the colon-separated
//! uppercase form pilots pin, so clients can compare without re-hashing
//! the body.

use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};

use crate::pki::RaetiaCa;
use crate::AppState;

const FP_HEADER: &str = "x-raetia-ca-fingerprint-sha256";

#[utoipa::path(
    get,
    path = "/.well-known/raetia-ca-root.pem",
    tag = "well-known",
    responses(
        (status = 200, description = "Raetia Root CA certificate, PEM-encoded. Response carries `X-Raetia-CA-Fingerprint-SHA256` (colon-separated upper hex) and an ETag matching the fingerprint for conditional GETs.", content_type = "application/x-pem-file"),
        (status = 503, description = "This instance did not load a Raetia Root CA at startup — treat as a hard failure of the trust-establishment step"),
    )
)]
pub async fn raetia_ca_root(State(state): State<AppState>) -> Response {
    render(state.ca.as_deref())
}

/// Pure render helper. Factored out of the axum handler so the branching
/// logic (503 vs 200, headers, body) is unit-testable without standing
/// up a full `AppState` (which carries a `PgPool`).
fn render(ca: Option<&RaetiaCa>) -> Response {
    let Some(ca) = ca else {
        tracing::warn!("GET /.well-known/raetia-ca-root.pem — CA not loaded at startup");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"raetia root CA not loaded on this instance"}"#,
        )
            .into_response();
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-pem-file"),
    );
    // One hour. The Root CA has a 10-year validity and changes essentially
    // never; the only reason this isn't an immutable cache is so an
    // emergency rotation (Phase B·H) propagates within the hour.
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    // Advertise the fingerprint in a response header so a client can skip
    // the hash step when all it wants is pinning confirmation.
    if let Ok(hv) = HeaderValue::from_str(&ca.fingerprint_sha256()) {
        headers.insert(FP_HEADER, hv);
    }
    // ETag the fingerprint too — it's a compact, stable identifier for the
    // CA bytes, so conditional GETs become free.
    if let Ok(hv) = HeaderValue::from_str(&format!("\"{}\"", ca.fingerprint_sha256())) {
        headers.insert(header::ETAG, hv);
    }

    (StatusCode::OK, headers, ca.root_cert_pem().to_string()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    // A disposable Ed25519 self-signed CA, generated for tests only.
    // Produced with the same openssl invocation ca-init.sh uses on the
    // VPS, so the DER shape matches the real Root CA.
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBsDCCAWKgAwIBAgIUNGyPVERjA0ddwuzRVvmhz1/lMIUwBQYDK2VwMEQxCzAJ\n\
BgNVBAYTAkNIMRcwFQYDVQQKDA5SYWV0aWEgTGFicyBBRzEcMBoGA1UEAwwTUmFl\n\
dGlhIFRlc3QgUm9vdCBDQTAeFw0yNjEyMTkyMTQwNDJaFw0yNzEyMTkyMTQwNDJa\n\
MEQxCzAJBgNVBAYTAkNIMRcwFQYDVQQKDA5SYWV0aWEgTGFicyBBRzEcMBoGA1UE\n\
AwwTUmFldGlhIFRlc3QgUm9vdCBDQTAqMAUGAytlcAMhAHIh39kn4augeU88QySK\n\
nfUvfLnWaDj08peAckSg3dMlo2YwZDAfBgNVHSMEGDAWgBRc8lVZwM7O4gCJXXMZ\n\
XETY35NRzDASBgNVHRMBAf8ECDAGAQH/AgEBMA4GA1UdDwEB/wQEAwIBBjAdBgNV\n\
HQ4EFgQUXPJVWcDOzuIAiV1zGVxE2N+TUcwwBQYDK2VwA0EAipoaFR1mK2+N4AlS\n\
xDsBqxE+uGePjdvX7yHHEs2iuvjxiqlWbFwMLZohX7IBaXLGoZUbyxXSafYjnnAO\n\
uYmBAw==\n\
-----END CERTIFICATE-----\n";

    // Fingerprint of TEST_CA_PEM, produced by:
    //   openssl x509 -in c.pem -noout -fingerprint -sha256
    // Keep in sync if TEST_CA_PEM ever changes.
    const TEST_CA_FP: &str =
        "E6:F1:44:65:59:3E:66:7D:1D:7B:4E:BF:D4:02:5A:D1:94:7F:FC:95:61:7E:21:3F:16:6B:B4:92:A2:FE:1B:7B";

    fn test_ca() -> RaetiaCa {
        RaetiaCa::from_pem_str(TEST_CA_PEM).expect("test CA should parse")
    }

    #[tokio::test]
    async fn no_ca_loaded_returns_503_json() {
        let resp = render(None);
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let ctype = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ctype.starts_with("application/json"), "got {ctype}");
        let body = to_bytes(resp.into_body(), 4096).await.unwrap();
        let s = std::str::from_utf8(&body).unwrap();
        assert!(s.contains("not loaded"), "body: {s}");
    }

    #[tokio::test]
    async fn loaded_ca_returns_pem_body_and_headers() {
        let ca = test_ca();
        let resp = render(Some(&ca));
        assert_eq!(resp.status(), StatusCode::OK);

        let h = resp.headers().clone();
        assert_eq!(
            h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/x-pem-file"),
        );
        assert_eq!(
            h.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("public, max-age=3600"),
        );
        assert_eq!(
            h.get(FP_HEADER).and_then(|v| v.to_str().ok()),
            Some(TEST_CA_FP),
        );
        let etag = h
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(etag, format!("\"{TEST_CA_FP}\""));

        let body = to_bytes(resp.into_body(), 8192).await.unwrap();
        let s = std::str::from_utf8(&body).unwrap();
        assert!(
            s.starts_with("-----BEGIN CERTIFICATE-----"),
            "body did not start with PEM header: {s:?}"
        );
        assert!(
            s.trim_end().ends_with("-----END CERTIFICATE-----"),
            "body did not end with PEM footer"
        );
    }

    #[test]
    fn fingerprint_matches_known_value() {
        let ca = test_ca();
        assert_eq!(ca.fingerprint_sha256(), TEST_CA_FP);
    }
}
