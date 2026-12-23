//! NGSI-LD `@context` documents served by the Raetia service.
//!
//! Design discipline (Track N·N2a):
//!
//! * We follow Smart Data Models (SDM) conventions everywhere so each of
//!   the four scenario contexts is a drop-in candidate for the SDM
//!   `incubated` repo later: entity types in PascalCase, properties in
//!   camelCase, parties modelled as **Relationships to
//!   dataModel.Organization** entities (never inline name/LEI blobs),
//!   and schema.org terms borrowed where a direct equivalent exists
//!   (via `derivedFrom`-style aliasing in the JSON-LD vocab).
//! * Organization URNs follow the FIWARE convention
//!   `urn:ngsi-ld:Organization:<LEI>`. The Smart Data Model
//!   `Organization` already carries `legalName` and `taxID`; our vocab
//!   adds `lei` under the `raetia:` namespace until SDM Organization
//!   gains it natively.
//! * Where SDM has nothing (BatchRelease, ReinsuranceSettlement),
//!   Raetia defines the entity type itself — but shaped as if we were
//!   submitting it to SDM today (schema.org alignment first, custom
//!   `raetia:` terms only when nothing public fits).
//! * Where schema.org does cover a term (`schema:Invoice`,
//!   `schema:ParcelDelivery`, `schema:totalPaymentDue`,
//!   `schema:trackingNumber`), the context maps our term to the
//!   schema.org IRI so downstream JSON-LD consumers see the same vocab
//!   SDM uses.
//!
//! `GET /ngsi-ld/context/v1` — core Raetia vocab (`raetiaSignature`).
//! `GET /ngsi-ld/context/<model>/v1` — per-scenario extension context.
//!
//! All contexts are static strings embedded in the binary so a
//! misconfigured deploy cannot 404 them, and every response carries a
//! one-day `Cache-Control`.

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

// ---------------------------------------------------------------------------
// Scenario extension contexts (Track N·N2a)
// ---------------------------------------------------------------------------

/// `GET /ngsi-ld/context/invoice/v1` — Raetia's `Invoice` entity type.
///
/// Shaped as a Smart Data Models candidate derived from
/// `schema.org/Invoice`: `accountId`, `totalPaymentDue` (schema.org),
/// `paymentDueDate` (schema.org), `customer` and `provider` as
/// Relationships to `dataModel.Organization` entities. Raetia additions
/// live under `raetia:` and name only what schema.org / SDM don't
/// already cover: `paymentAuthorisation` (bool flag) and `authorisedBy`
/// (Relationship to Organization).
const INVOICE_LD_CONTEXT: &str = r#"{
  "@context": {
    "raetia":              "https://raetia.swiss/ns/invoice/v1#",
    "schema":              "https://schema.org/",
    "xsd":                 "http://www.w3.org/2001/XMLSchema#",

    "Invoice":             "schema:Invoice",
    "accountId":           "schema:accountId",
    "totalPaymentDue":     "schema:totalPaymentDue",
    "priceCurrency":       "schema:priceCurrency",
    "paymentDueDate":      { "@id": "schema:paymentDueDate", "@type": "xsd:date" },
    "paymentStatus":       "schema:paymentStatus",

    "customer":            { "@id": "schema:customer", "@type": "@id" },
    "provider":            { "@id": "schema:provider", "@type": "@id" },

    "paymentAuthorisation":"raetia:paymentAuthorisation",
    "authorisedBy":        { "@id": "raetia:authorisedBy", "@type": "@id" },
    "authorisedAt":        { "@id": "raetia:authorisedAt", "@type": "xsd:dateTime" },
    "invoiceReference":    "raetia:invoiceReference"
  }
}
"#;

/// `GET /ngsi-ld/context/shipment/v1` — Raetia's `Shipment` entity type.
///
/// Shaped as a Smart Data Models candidate derived from
/// `schema.org/ParcelDelivery`: `trackingNumber`, `hasDeliveryMethod`
/// (schema.org); `origin` and `destination` as Relationships to
/// `dataModel.Organization` entities. Raetia additions cover the
/// chain-of-custody semantics schema.org omits: `chainOfCustody`
/// (array of custody hop objects with `hopFrom`, `hopTo`, `hopAt`),
/// `goodsDescription`, `quantityKg`, `batchId`.
const SHIPMENT_LD_CONTEXT: &str = r#"{
  "@context": {
    "raetia":              "https://raetia.swiss/ns/shipment/v1#",
    "schema":              "https://schema.org/",
    "xsd":                 "http://www.w3.org/2001/XMLSchema#",

    "Shipment":            "schema:ParcelDelivery",
    "trackingNumber":      "schema:trackingNumber",
    "hasDeliveryMethod":   "schema:hasDeliveryMethod",

    "origin":              { "@id": "raetia:origin",      "@type": "@id" },
    "destination":         { "@id": "raetia:destination", "@type": "@id" },

    "chainOfCustody":      "raetia:chainOfCustody",
    "hopFrom":             { "@id": "raetia:hopFrom", "@type": "@id" },
    "hopTo":               { "@id": "raetia:hopTo",   "@type": "@id" },
    "hopAt":               { "@id": "raetia:hopAt",   "@type": "xsd:dateTime" },

    "goodsDescription":    "raetia:goodsDescription",
    "quantityKg":          { "@id": "raetia:quantityKg", "@type": "xsd:double" },
    "batchId":             "raetia:batchId"
  }
}
"#;

/// `GET /ngsi-ld/context/batch-release/v1` — Raetia's `BatchRelease`
/// entity type.
///
/// No public FIWARE Smart Data Model exists for pharma GMP batch
/// release / Certificate-of-Analysis. Shaped as if submitting to SDM
/// today: `manufacturer` and `customer` as Relationships to
/// `dataModel.Organization`, assay results grouped under
/// `assayResults` (sub-properties typed with `xsd:` primitives),
/// release metadata as top-level Properties.
const BATCH_RELEASE_LD_CONTEXT: &str = r#"{
  "@context": {
    "raetia":              "https://raetia.swiss/ns/batch-release/v1#",
    "schema":              "https://schema.org/",
    "xsd":                 "http://www.w3.org/2001/XMLSchema#",

    "BatchRelease":        "raetia:BatchRelease",
    "batchId":             "raetia:batchId",
    "product":             "raetia:product",
    "productName":         "raetia:productName",
    "cas":                 "raetia:cas",
    "site":                "schema:address",

    "manufacturer":        { "@id": "raetia:manufacturer", "@type": "@id" },
    "customer":            { "@id": "schema:customer",     "@type": "@id" },

    "assayResults":        "raetia:assayResults",
    "purityPct":           { "@id": "raetia:purityPct",         "@type": "xsd:double" },
    "waterContentPct":     { "@id": "raetia:waterContentPct",   "@type": "xsd:double" },
    "specificationMet":    { "@id": "raetia:specificationMet",  "@type": "xsd:boolean" },

    "releaseDate":         { "@id": "raetia:releaseDate", "@type": "xsd:date" }
  }
}
"#;

/// `GET /ngsi-ld/context/reinsurance-settlement/v1` — Raetia's
/// `ReinsuranceSettlement` entity type.
///
/// No public FIWARE Smart Data Model exists for reinsurance
/// settlements. Shaped as if submitting to SDM today: `cedent` and
/// `reinsurer` as Relationships to `dataModel.Organization`, payout
/// values typed with xsd primitives, IBAN as a plain string Property
/// (not Property-encoded further — SDM convention for identifiers).
const REINSURANCE_SETTLEMENT_LD_CONTEXT: &str = r#"{
  "@context": {
    "raetia":              "https://raetia.swiss/ns/reinsurance-settlement/v1#",
    "schema":              "https://schema.org/",
    "xsd":                 "http://www.w3.org/2001/XMLSchema#",

    "ReinsuranceSettlement":"raetia:ReinsuranceSettlement",
    "treatyReference":     "raetia:treatyReference",
    "claimReference":      "raetia:claimReference",

    "cedent":              { "@id": "raetia:cedent",    "@type": "@id" },
    "reinsurer":           { "@id": "raetia:reinsurer", "@type": "@id" },

    "payoutAmount":        { "@id": "raetia:payoutAmount",   "@type": "xsd:double" },
    "payoutCurrency":      "raetia:payoutCurrency",
    "iban":                "raetia:iban",
    "valueDate":           { "@id": "raetia:valueDate", "@type": "xsd:date" },

    "issuedAt":            { "@id": "schema:dateCreated", "@type": "xsd:dateTime" }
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

pub async fn context() -> impl IntoResponse {
    serve_ld_json(RAETIA_LD_CONTEXT)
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

    #[test]
    fn scenario_contexts_use_schema_org_where_available() {
        // SDM discipline: borrow schema.org terms where they exist rather
        // than minting new raetia:* ones. This test is a canary: if we ever
        // accidentally drop the schema.org binding for a term schema.org
        // defines (`Invoice`, `trackingNumber`, `customer`, etc.), we'll
        // notice before SDM reviewers do.
        let invoice: serde_json::Value = serde_json::from_str(INVOICE_LD_CONTEXT).unwrap();
        assert_eq!(invoice["@context"]["Invoice"], "schema:Invoice");
        assert_eq!(
            invoice["@context"]["totalPaymentDue"],
            "schema:totalPaymentDue"
        );
        assert_eq!(invoice["@context"]["accountId"], "schema:accountId");

        let shipment: serde_json::Value = serde_json::from_str(SHIPMENT_LD_CONTEXT).unwrap();
        assert_eq!(shipment["@context"]["Shipment"], "schema:ParcelDelivery");
        assert_eq!(shipment["@context"]["trackingNumber"], "schema:trackingNumber");
    }
}
