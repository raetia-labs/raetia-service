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

## 7. SDM-first design discipline

Everything Raetia emits on the NGSI-LD path is designed as if we were
submitting it to Smart Data Models (SDM) today. That gates four rules
every scenario context and every demo-UI entity-builder follows:

1. **Shape** — entity types in PascalCase (`Invoice`, `Shipment`,
   `BatchRelease`), properties in camelCase, values wrapped in
   `{"type":"Property","value":…}` or `{"type":"Relationship","object":"urn:…"}`
   per NGSI-LD core. No bare `{"amount": 123}`.
2. **Reuse** — where schema.org has the term, we borrow it in the
   `@context` (e.g. `"Invoice": "schema:Invoice"`,
   `"trackingNumber": "schema:trackingNumber"`,
   `"customer": { "@id": "schema:customer", "@type": "@id" }`). SDM's
   own `Organization` model is `derivedFrom: schema.org/Organization`
   — we use the same source.
3. **Parties as Relationships** — payer, payee, manufacturer, cedent,
   reinsurer, origin, destination are never inline name/LEI blobs.
   They're Relationships to `dataModel.Organization` entities, with
   the convention
   ```
   urn:ngsi-ld:Organization:<LEI>
   ```
   so a verifier can dereference the party from a GLEIF record or a
   broker holding the Organization entity. The LEI is carried on the
   Organization's own `raetia:lei` property until SDM Organization
   gains it natively — track issue upstream rather than mint a
   duplicate on the invoice/shipment side.
4. **Only mint `raetia:` terms when nothing public fits** —
   `raetiaSignature`, `chainOfCustody`, `paymentAuthorisation`,
   `assayResults`, `treatyReference`. Each one is a candidate SDM
   submission; we host them under `raetia.swiss/ns/<model>/v1#` so
   they can later be re-homed under `smart-data-models.github.io/...`
   without a URL change at the caller (we leave both resolvable).

## 8. Scenario model mappings (Track N·N2a)

Each demo scenario now maps to a Smart Data Model (where one exists)
and ships with a Raetia extension `@context` that adds the vocab
layered on top of it. Pair the Raetia extension and — where
applicable — the FIWARE SDM context in the request's `contexts: []`:

All four scenario types are **candidate SDM submissions today** —
there is no `dataModel.SupplyChain` repo; `Invoice` and `Shipment` are
not defined anywhere in the Smart Data Models catalogue; and no
`BatchRelease` or `ReinsuranceSettlement` exist either. The Raetia
extension is therefore the authoritative shape for the moment, and
each of the four maps cleanly into an `incubated/` submission later
(see task #16).

| Scenario   | Entity type              | schema.org alignment       | Raetia extension                                                     | SDM status today        |
| ---------- | ------------------------ | -------------------------- | -------------------------------------------------------------------- | ----------------------- |
| treasury   | `Invoice`                | `schema.org/Invoice`       | `https://api.raetia.swiss/ngsi-ld/context/invoice/v1`                | Candidate (not in SDM)  |
| custody    | `Shipment`               | `schema.org/ParcelDelivery`| `https://api.raetia.swiss/ngsi-ld/context/shipment/v1`               | Candidate (not in SDM)  |
| batch      | `BatchRelease`           | *(no equivalent)*          | `https://api.raetia.swiss/ngsi-ld/context/batch-release/v1`          | Candidate (not in SDM)  |
| insurance  | `ReinsuranceSettlement`  | *(no equivalent)*          | `https://api.raetia.swiss/ngsi-ld/context/reinsurance-settlement/v1` | Candidate (not in SDM)  |

Parties on every scenario are **Relationships** to
`dataModel.Organization` entities with the URN convention
`urn:ngsi-ld:Organization:<LEI>`. That means a signed Invoice carries
`customer` and `provider` pointing at Organization URNs — not inline
`{legal_name, lei}` blobs — and a signed Shipment carries `origin`,
`destination`, and `chainOfCustody[].hopFrom` / `hopTo` the same way.
A verifier dereferences the Organization entity from GLEIF (or a
broker that holds it) rather than trusting values baked into the
signed object.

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

## 9. Demo UI (Track N·N2b)

The live demo at `demo.raetia.swiss` exercises both paths. A top-bar
chip — **"NGSI-LD · FIWARE"** — toggles between the legacy
`payload_b64` call and the Track-N `format=ngsi-ld` call for every
scenario. The toggle is persisted in `localStorage` so a reload keeps
the mode.

Each scenario carries an `ngsiLd: { type, contexts, build(d) }` block.
`build()` projects the scenario's working document into the SDM shape
documented in §7-§8 — Relationships to `urn:ngsi-ld:Organization:<LEI>`
for every party, `{type:"Property", value: …}` wrapping for every
value. When the toggle is on, `POST /v1/sign` returns a `signed_entity`
that the UI shows directly in the signature panel; tamper + verify
still work because the entity is re-derived from the (possibly
tampered) working doc at verify time.

## 10. Publishing to a broker (Track N·N3)

The Raetia service does one thing: **sign**. It does not wrap the
NGSI-LD broker API. To publish a signed entity, a client calls the
broker's own standard NGSI-LD endpoint directly with the `signed_entity`
as the body — byte-for-byte, no translation.

The reference broker in this deployment is **Coraine** (SEAMWARE, C,
ETSI GS CIM 009 v1.9.1 conformant; `https://coraine.readthedocs.io`),
fronted by Caddy at **`broker.raetia.swiss`**:

- `GET  /ngsi-ld/v1/entities/<id>` — **public, no auth**. Anyone can
  fetch a signed entity back and re-verify it. CORS is permissive on
  GET so a FIWARE partner or an SDM reviewer can `fetch()` it from
  another origin.
- `POST / PATCH / DELETE /ngsi-ld/v1/*` — **require `X-Raetia-Broker-Key`**
  in Phase A. Caddy injects it server-side; the browser never sees it.
  Phase B swaps the shared secret for Coraine's own authorization
  plugin that accepts FIWARE Data Space Connector JWTs.

### Example — publish, fetch, re-verify

```sh
# 1. Sign an NGSI-LD Invoice via the Raetia service.
curl -s -X POST https://api.raetia.swiss/v1/sign \
  -H "X-Raetia-Key: $KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "key_id":    "…",
    "format":    "ngsi-ld",
    "payload_json": {"id":"urn:ngsi-ld:Invoice:INV-42","type":"Invoice",
                     "amount":{"type":"Property","value":1234}},
    "contexts":  ["https://api.raetia.swiss/ngsi-ld/context/invoice/v1"]
  }' | jq -c '.signed_entity' > entity.json

# 2. Publish to the broker — plain NGSI-LD.
curl -s -X POST https://broker.raetia.swiss/ngsi-ld/v1/entities \
  -H "X-Raetia-Broker-Key: $BROKER_KEY" \
  -H "Content-Type: application/ld+json" \
  --data-binary @entity.json

# 3. Fetch it back — no auth. CORS allows a browser fetch() too.
curl -s https://broker.raetia.swiss/ngsi-ld/v1/entities/urn:ngsi-ld:Invoice:INV-42 \
  -H "Accept: application/ld+json" > entity-roundtrip.json

# 4. Re-verify. The raetiaSignature in the fetched entity covers the
#    canonical bytes Raetia JCS-signed; strip @context and
#    raetiaSignature, send the rest back to /v1/verify-signature.
jq 'del(."@context", .raetiaSignature)' entity-roundtrip.json > verify-input.json
curl -s -X POST https://api.raetia.swiss/v1/verify-signature \
  -H "Content-Type: application/json" \
  -d "$(jq -cn --arg kid "…" --arg sig "$(jq -r '.raetiaSignature.value.signatureB64' entity-roundtrip.json)" \
    --argjson p "$(cat verify-input.json)" '{key_id:$kid, payload_json:$p, signature_b64:$sig}')" \
  | jq '.valid'  # true
```

### Discovery model

The broker's own `GET /ngsi-ld/v1/entities?type=Invoice&q=…` returns a
list. An SDM-conformant consumer, a Scorpio instance mirroring state,
or a FIWARE DSC-wrapped application can subscribe with
`POST /ngsi-ld/v1/subscriptions` and receive notifications on new
signed entities — no Raetia-side glue.

Smoke step 14 (`scripts/smoke.sh`) runs the full round-trip in CI on
every push to main.

## 11. Next tracks

- **N2c** — Submit `RaetiaSignature`, `Invoice`, `Shipment`,
  `BatchRelease`, and `ReinsuranceSettlement` to the SDM `incubated`
  repo as candidate data models (task #16). Order: start with
  `RaetiaSignature` as a cross-sector Property, then `Invoice +
  Shipment` as a new `dataModel.SupplyChain` subject proposal. The
  live broker (N·N3, above) gives the SDM reviewer a working
  dereferenceable example of each entity.
- **FIWARE DSC integration** — swap the broker's shared-secret auth
  for Coraine's `authorization` plugin configured to accept DSC
  JWTs, and wire a small adapter so a Raetia tenant can be a DSC
  provider end-to-end.
