//! `GET /ngsi-ld/context/v1` — Raetia's NGSI-LD @context document.
//!
//! Published as `application/ld+json` so an NGSI-LD context broker (or any
//! JSON-LD client) can resolve the vocab terms Raetia adds on top of the
//! NGSI-LD core: `raetiaSignature` and its inner Property fields.
//!
//! The context is static and small; served inline rather than from disk
//! so a misconfigured deploy cannot 404 it.

use axum::{
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
};

const RAETIA_LD_CONTEXT: &str = r#"{
  "@context": {
    "raetia":         "https://raetia.swiss/ns/v1#",
    "xsd":            "http://www.w3.org/2001/XMLSchema#",

    "raetiaSignature":  "raetia:raetiaSignature",
    "algorithm":        "raetia:algorithm",
    "signatureB64":     "raetia:signatureB64",
    "keyId":            "raetia:keyId",
    "tenantId":         "raetia:tenantId",
    "legalName":        "raetia:legalName",
    "lei":              "raetia:lei",
    "signedAt":         { "@id": "raetia:signedAt",  "@type": "xsd:dateTime" },
    "canonicalization": "raetia:canonicalization",
    "eventHashHex":     "raetia:eventHashHex",
    "eventSeq":         { "@id": "raetia:eventSeq",  "@type": "xsd:long" }
  }
}
"#;

pub async fn context() -> impl IntoResponse {
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/ld+json"),
    );
    // Static document — allow CDNs / brokers to cache for a day.
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    (StatusCode::OK, h, RAETIA_LD_CONTEXT)
}
