//! NGSI-LD `@context` documents served by the Raetia service.
//!
//! * `GET /ngsi-ld/context/v1` — the core Raetia vocab added on top of the
//!   NGSI-LD core context: `raetiaSignature` and its inner Property fields.
//!   Every signed envelope links to this one.
//!
//! * `GET /ngsi-ld/context/<model>/v1` — per-scenario extension contexts
//!   (Track N·N2). Each adds the vocab terms Raetia layers on top of a
//!   FIWARE Smart Data Model (or, where no suitable SDM exists, defines
//!   the model itself). Demo scenarios reference one of these alongside
//!   the core Raetia context when signing with `format=ngsi-ld`.
//!
//! All contexts are static strings embedded in the binary — a
//! misconfigured deploy cannot 404 them, and the responses carry a
//! one-day `Cache-Control` so a broker fetches them at most daily.

use axum::{
    extract::Path,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
};

// ---------------------------------------------------------------------------
// Core Raetia context (linked from every NGSI-LD envelope the service emits)
// ---------------------------------------------------------------------------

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
    serve_ld_json(RAETIA_LD_CONTEXT)
}

// ---------------------------------------------------------------------------
// Scenario extension contexts (Track N·N2)
// ---------------------------------------------------------------------------

/// `GET /ngsi-ld/context/invoice/v1` — Raetia additions on top of the
/// FIWARE Smart Data Model `Invoice` (dataModel.SupplyChain). Adds the
/// payment-authorisation and party-LEI terms the treasury scenario needs
/// alongside the SDM's own vocab.
const INVOICE_LD_CONTEXT: &str = r#"{
  "@context": {
    "raetia":              "https://raetia.swiss/ns/invoice/v1#",
    "xsd":                 "http://www.w3.org/2001/XMLSchema#",

    "paymentAuthorisation":"raetia:paymentAuthorisation",
    "payer":               "raetia:payer",
    "payee":               "raetia:payee",
    "legalName":           "raetia:legalName",
    "lei":                 "raetia:lei",
    "amount":              "raetia:amount",
    "currency":            "raetia:currency",
    "dueDate":             { "@id": "raetia:dueDate",   "@type": "xsd:date" },
    "issuedAt":            { "@id": "raetia:issuedAt",  "@type": "xsd:dateTime" },
    "invoiceReference":    "raetia:invoiceReference"
  }
}
"#;

/// `GET /ngsi-ld/context/shipment/v1` — Raetia additions on top of the
/// FIWARE Smart Data Model `Shipment` (dataModel.SupplyChain). Adds the
/// chain-of-custody terms for the Clariant → Nestlé scenario.
const SHIPMENT_LD_CONTEXT: &str = r#"{
  "@context": {
    "raetia":              "https://raetia.swiss/ns/shipment/v1#",
    "xsd":                 "http://www.w3.org/2001/XMLSchema#",

    "chainOfCustody":      "raetia:chainOfCustody",
    "shipmentReference":   "raetia:shipmentReference",
    "origin":              "raetia:origin",
    "destination":         "raetia:destination",
    "facility":            "raetia:facility",
    "legalName":           "raetia:legalName",
    "lei":                 "raetia:lei",
    "goodsDescription":    "raetia:goodsDescription",
    "quantityKg":          { "@id": "raetia:quantityKg", "@type": "xsd:double" },
    "batchId":             "raetia:batchId",
    "hops":                "raetia:hops",
    "hopFrom":             "raetia:hopFrom",
    "hopTo":               "raetia:hopTo",
    "hopAt":               { "@id": "raetia:hopAt",      "@type": "xsd:dateTime" }
  }
}
"#;

/// `GET /ngsi-ld/context/batch-release/v1` — Raetia's own `BatchRelease`
/// model for GMP Certificate-of-Analysis. No public FIWARE Smart Data
/// Model existed for pharma batch release at the time of writing, so this
/// context defines both the entity type and its vocab.
const BATCH_RELEASE_LD_CONTEXT: &str = r#"{
  "@context": {
    "raetia":              "https://raetia.swiss/ns/batch-release/v1#",
    "xsd":                 "http://www.w3.org/2001/XMLSchema#",

    "BatchRelease":        "raetia:BatchRelease",
    "batchId":             "raetia:batchId",
    "product":             "raetia:product",
    "productName":         "raetia:productName",
    "cas":                 "raetia:cas",
    "manufacturer":        "raetia:manufacturer",
    "customer":            "raetia:customer",
    "legalName":           "raetia:legalName",
    "lei":                 "raetia:lei",
    "site":                "raetia:site",
    "assayResults":        "raetia:assayResults",
    "purityPct":           { "@id": "raetia:purityPct",         "@type": "xsd:double" },
    "waterContentPct":     { "@id": "raetia:waterContentPct",   "@type": "xsd:double" },
    "specificationMet":    { "@id": "raetia:specificationMet",  "@type": "xsd:boolean" },
    "releaseDate":         { "@id": "raetia:releaseDate",       "@type": "xsd:date" }
  }
}
"#;

/// `GET /ngsi-ld/context/reinsurance-settlement/v1` — Raetia's own
/// `ReinsuranceSettlement` model. No public FIWARE Smart Data Model
/// existed for reinsurance settlements; this context defines the entity
/// type and its vocab.
const REINSURANCE_SETTLEMENT_LD_CONTEXT: &str = r#"{
  "@context": {
    "raetia":              "https://raetia.swiss/ns/reinsurance-settlement/v1#",
    "xsd":                 "http://www.w3.org/2001/XMLSchema#",

    "ReinsuranceSettlement":"raetia:ReinsuranceSettlement",
    "treatyReference":     "raetia:treatyReference",
    "claimReference":      "raetia:claimReference",
    "cedent":              "raetia:cedent",
    "reinsurer":           "raetia:reinsurer",
    "legalName":           "raetia:legalName",
    "lei":                 "raetia:lei",
    "payout":              "raetia:payout",
    "amount":              "raetia:amount",
    "currency":            "raetia:currency",
    "iban":                "raetia:iban",
    "valueDate":           { "@id": "raetia:valueDate", "@type": "xsd:date" },
    "issuedAt":            { "@id": "raetia:issuedAt",  "@type": "xsd:dateTime" }
  }
}
"#;

/// `GET /ngsi-ld/context/<model>/v1`. The path segment picks the extension
/// context; unknown models return 404 so callers see a hard failure rather
/// than a silently-wrong broker schema. Keep the match in sync with
/// `docs/ngsi-ld.md` §"Scenario model mappings".
pub async fn scenario_context(Path(model): Path<String>) -> axum::response::Response {
    let body: Option<&'static str> = match model.as_str() {
        "invoice" => Some(INVOICE_LD_CONTEXT),
        "shipment" => Some(SHIPMENT_LD_CONTEXT),
        "batch-release" => Some(BATCH_RELEASE_LD_CONTEXT),
        "reinsurance-settlement" => Some(REINSURANCE_SETTLEMENT_LD_CONTEXT),
        _ => None,
    };

    match body {
        Some(b) => serve_ld_json(b).into_response(),
        None => {
            let err = axum::Json(serde_json::json!({
                "error": format!("unknown scenario context '{model}'"),
            }));
            (StatusCode::NOT_FOUND, err).into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// shared response shape — application/ld+json, 1-day cache
// ---------------------------------------------------------------------------

fn serve_ld_json(body: &'static str) -> impl IntoResponse {
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/ld+json"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    (StatusCode::OK, h, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_extension_context_parses_and_links_a_raetia_namespace() {
        // Guard against a typo in the raw string: every extension context
        // must parse as JSON and declare the "raetia" namespace prefix.
        for (name, body) in [
            ("core", RAETIA_LD_CONTEXT),
            ("invoice", INVOICE_LD_CONTEXT),
            ("shipment", SHIPMENT_LD_CONTEXT),
            ("batch-release", BATCH_RELEASE_LD_CONTEXT),
            ("reinsurance-settlement", REINSURANCE_SETTLEMENT_LD_CONTEXT),
        ] {
            let v: serde_json::Value =
                serde_json::from_str(body).unwrap_or_else(|e| panic!("{name}: {e}"));
            let ns = v["@context"]["raetia"]
                .as_str()
                .unwrap_or_else(|| panic!("{name}: missing raetia prefix"));
            assert!(
                ns.starts_with("https://raetia.swiss/ns/"),
                "{name}: raetia namespace must live under raetia.swiss/ns/, got {ns}"
            );
        }
    }
}
