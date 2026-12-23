# NGSI-LD envelope on `POST /v1/sign` (Track N·N1)

Raetia signs arbitrary bytes. For callers already working in the FIWARE
ecosystem — or any JSON-LD / NGSI-LD context broker — we also emit the
signed payload as an NGSI-LD entity carrying a `raetiaSignature`
Property. That makes a Raetia-signed invoice, shipment, or device
reading drop-in postable to a context broker like Scorpio, Orion-LD, or
Coraine without a translation layer.

## 1. Request shape

```json
POST /v1/sign
Content-Type: application/json
X-Raetia-Key: …

{
  "key_id":    "…",
  "format":    "ngsi-ld",
  "payload_json": {
    "id":     "urn:ngsi-ld:Invoice:INV-42",
    "type":   "Invoice",
    "amount": { "type": "Property", "value": 1234 }
  },
  "contexts": [
    "https://smart-data-models.github.io/dataModel.SupplyChain/Invoice/context.jsonld"
  ],
  "actor":    "user:alice@acme.example",
  "policy":   "invoice-v1"
}
```

Rules:

- Exactly one of `payload_b64` / `payload_json` must be set. `format =
  "ngsi-ld"` requires `payload_json` (the server returns `400
  ngsi-ld-needs-json` otherwise).
- `format` defaults to `"raw"`, which keeps the pre-Track-N response
  shape byte-for-byte.
- `contexts` is appended after the two mandatory `@context` entries (see
  §2). Leave it empty if you are not using a Smart Data Model.

## 2. Canonicalisation

Before signing, the server serialises `payload_json` with **RFC 8785
JCS** (JSON Canonicalization Scheme, via the `serde_jcs` crate). The
signature covers the JCS bytes, so a counterparty can re-canonicalise
the same JSON object — in any language, any whitespace, any key order —
and verify without matching the sender's serialisation.

## 3. Response shape

In addition to the existing `signature_b64`, `key_id`, `tenant_id`, and
`event` fields, the response now includes a `signed_entity` when
`format = "ngsi-ld"`:

```json
{
  "signature_b64": "…",
  "key_id":        "…",
  "tenant_id":     "…",
  "event":         { … hash-chained provenance event … },
  "signed_entity": {
    "@context": [
      "https://uri.etsi.org/ngsi-ld/v1/ngsi-ld-core-context-v1.8.jsonld",
      "https://api.raetia.swiss/ngsi-ld/context/v1",
      "https://smart-data-models.github.io/dataModel.SupplyChain/Invoice/context.jsonld"
    ],
    "id":     "urn:ngsi-ld:Invoice:INV-42",
    "type":   "Invoice",
    "amount": { "type": "Property", "value": 1234 },
    "raetiaSignature": {
      "type": "Property",
      "value": {
        "algorithm":        "Ed25519",
        "signatureB64":     "…",
        "keyId":            "…",
        "tenantId":         "…",
        "legalName":        "Acme AG",
        "lei":              "5493001KJTIIGC8Y1R12",
        "signedAt":         "2026-12-23T10:00:00+00:00",
        "canonicalization": "RFC8785-JCS",
        "eventHashHex":     "…",
        "eventSeq":         7
      }
    }
  }
}
```

Shape rules the wrap applies:

- `@context` is always rebuilt as an array in a canonical order:
  1. NGSI-LD core context v1.8.
  2. Raetia's `@context` (`/ngsi-ld/context/v1`, see §4).
  3. Each entry from the request's `contexts[]`.
  4. Finally, any `@context` the caller embedded in `payload_json`, so
     a Smart Data Model context passed either way still ends up in the
     entity.
- `id` and `type` default to `urn:ngsi-ld:RaetiaSigned:<hash-prefix>`
  and `"RaetiaSignedEntity"` only if the caller did not supply them.
  For a Smart Data Model payload, set them yourself.
- `raetiaSignature` is always a Property (NGSI-LD `type = "Property"`)
  with a `value` object. `lei` is omitted when the tenant has no vLEI.
- Non-object `payload_json` (an array, a string, a number) is wrapped
  under a `"value"` field on a fresh entity.

## 4. The `@context` document

`GET /ngsi-ld/context/v1` serves Raetia's JSON-LD `@context`. Responses:

- `Content-Type: application/ld+json`
- `Cache-Control: public, max-age=86400`

The document defines `raetiaSignature` and its inner fields under the
`raetia:` namespace (`https://raetia.swiss/ns/v1#`), with `signedAt` as
`xsd:dateTime` and `eventSeq` as `xsd:long`. Brokers and JSON-LD
clients that follow context URLs will resolve the vocab automatically.

## 5. Provenance is unchanged

The hash-chained event in `event` is computed over the same canonical
bytes that were signed (the JCS output for `payload_json`, or the raw
`payload_b64` bytes for the pre-Track-N path). `event.hash_hex` and
`event.prev_hash_hex` are therefore identical in `"raw"` vs
`"ngsi-ld"` for the same payload — the envelope is purely an output
transform, not a different protocol.

## 6. Compatibility

- Clients that keep using `payload_b64` with no `format` field see no
  change — same request, same response.
- The response is additive: `signed_entity` is omitted entirely in the
  default `"raw"` path, so existing clients don't need to update their
  schemas.
- The `raetiaSignature` Property is designed to round-trip through an
  NGSI-LD broker without alteration; a subscriber can read it straight
  back out and feed it to `POST /v1/verify-signature` with the
  canonical JCS re-serialisation of the surrounding entity.

## 7. Scenario model mappings (Track N·N2a)

Each demo scenario now maps to a Smart Data Model (where one exists)
and ships with a Raetia extension `@context` that adds the vocab
layered on top of it. Pair the Raetia extension and — where
applicable — the FIWARE SDM context in the request's `contexts: []`:

| Scenario   | Entity type              | SDM context                                                                             | Raetia extension                                                     |
| ---------- | ------------------------ | --------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| treasury   | `Invoice`                | `https://smart-data-models.github.io/dataModel.SupplyChain/Invoice/context.jsonld`      | `https://api.raetia.swiss/ngsi-ld/context/invoice/v1`                |
| custody    | `Shipment`               | `https://smart-data-models.github.io/dataModel.SupplyChain/Shipment/context.jsonld`     | `https://api.raetia.swiss/ngsi-ld/context/shipment/v1`               |
| batch      | `BatchRelease` (Raetia)  | *(no public SDM)*                                                                       | `https://api.raetia.swiss/ngsi-ld/context/batch-release/v1`          |
| insurance  | `ReinsuranceSettlement` (Raetia) | *(no public SDM)*                                                                | `https://api.raetia.swiss/ngsi-ld/context/reinsurance-settlement/v1` |

`GET /ngsi-ld/context/<model>/v1` serves each extension as
`application/ld+json` with a one-day cache. An unknown model returns
`404` so a typo at a caller fails hard rather than letting a broker see
a silently-wrong schema.

## 8. Verifying a Track-N-signed entity

`POST /v1/verify-signature` now accepts either `payload_b64` (unchanged)
or `payload_json` (Track N·N2a). When the sender used `format=ngsi-ld`
on `POST /v1/sign`, a counterparty verifies by sending the same JSON
object back on this endpoint; the server JCS-canonicalises it to the
same bytes it signed and verifies against the stored public key. No
JCS implementation is required on the caller side.

```json
POST /v1/verify-signature
{
  "key_id":        "…",
  "payload_json":  { "id": "urn:ngsi-ld:Invoice:INV-42", "type": "Invoice", "amount": { "type": "Property", "value": 1234 } },
  "signature_b64": "…"
}
→ { "valid": true, "tenant_authority": { … }, … }
```

Exactly one of `payload_b64` / `payload_json` must be set (400 otherwise).

## 9. Next tracks

- **N2b** — Demo UI: per-scenario `ngsiLd.build(d)` helpers that
  project each scenario's working document into a valid SDM entity +
  a "Sign as NGSI-LD" toggle in the top bar. Keeps the pre-Track-N
  `payload_b64` path as the default.
- **N3** — Ship a Coraine context-broker sidecar + publish/subscribe
  adapter so a Raetia tenant can emit signed entities to a broker with
  one additional flag.
