# Raetia PKI — eIDAS / ETSI alignment

> **Status.** This document describes the Raetia PKI as built through
> Phase B · E1a Stage 4 (December 2026). Raetia is **not** a Qualified
> Trust Service Provider. The design is deliberately shaped so that
> Phase C (QVI or QTSP partner issuance) and Phase D (own QTSP
> accreditation) are additive, not rewrites.
>
> Written for conformance assessors, regulated-industry buyers, and
> auditors doing due diligence. For engineering detail see
> [`../ARCHITECTURE.md`](../ARCHITECTURE.md) and
> [`../BUILD-LOG.md`](../BUILD-LOG.md). For operator runbook see
> [`../DEPLOY.md`](../DEPLOY.md).

---

## 1. Purpose and scope

Raetia binds a signing key held in a custody vault to a legal entity
verified against GLEIF, and issues an X.509 certificate so that any
third party can verify signatures without calling Raetia. This document
covers the X.509 side: the Raetia Root CA, the tenant leaf certificates
chained to it, the issuance and verification flows, and the alignment
with the European and Swiss regulatory frameworks they are designed to
fit.

Out of scope here: the tamper-evident provenance chain
(`ARCHITECTURE.md §4.3`), the GLEIF tenant binding
(`ARCHITECTURE.md §3.3`), and the demo delivery surface
(`ARCHITECTURE.md §2.6`). All three are relevant to the full trust
story, but this document is specifically the certificate design.

---

## 2. Regulatory framing

### 2.1 Where the current build sits

Raetia today provides a **self-operated** certification path rooted at
a self-signed Raetia Root CA (Phase B · E1a). It is **not** a
qualified electronic signature / seal under eIDAS 2.0, and does **not**
rely on inclusion in the EU List of Trusted Lists (LOTL) or on ZertES
accreditation. Verifiers trust Raetia leaf certificates by pinning the
SHA-256 fingerprint of the Raetia Root CA that we publish at
`/.well-known/raetia-ca-root.pem`.

This is sufficient for the pilot use cases — business-to-business
provenance and sender authentication — because both counterparties can
agree out-of-band on the Raetia fingerprint during contracting. It is
insufficient for anonymous verification by a regulator or a court, and
is not claimed otherwise.

### 2.2 The regulatory targets

Three frameworks matter in reverse order of binding strength:

| Framework | Scope | Raetia relationship |
| --- | --- | --- |
| **ETSI EN 319 412-1** | Subject encoding for legal and natural persons in trust service certificates | Compliant on subject encoding (see §4.2); certificates are shaped so a QTSP can re-issue them in the future without a schema change. |
| **eIDAS 2.0** (Regulation (EU) 2024/1183) | Electronic signatures, seals, timestamps, identification | Design point. Phase B · E2 adds RFC 3161 timestamps; Phase C explores a QTSP partnership; Phase D is own qualified accreditation if pilots justify it. |
| **ZertES** (Schweizer Bundesgesetz über die elektronische Signatur) | Swiss equivalent of eIDAS for qualified trust services | Same trajectory as eIDAS 2.0; pursued in parallel because the pilot cohort is Swiss. |
| **GLEIF LEI / vLEI governance** | Global identifier for legal entities; verifiable credential layer | Already relied on for tenant identity binding. Phase B · E3 introduces vLEI issuance (OOR / ECR) via a GLEIF Qualified vLEI Issuer partnership. |

The forward compatibility claim: a leaf certificate issued by the
current Raetia Root CA that follows §4.2 subject encoding can be
reissued under a qualified intermediate with no change to the signing
flow, no key rotation, and no API break, because the LEI binding and
the key material survive the issuer change.

---

## 3. The Raetia Root CA

| Property | Value |
| --- | --- |
| Algorithm | Ed25519 (RFC 8410) |
| Key length | 256 bits |
| Validity | 10 years from generation |
| Subject | `C=CH, O=Raetia Labs AG, CN=Raetia Root CA` |
| Issuer | self-signed |
| Basic constraints | `CA:TRUE, pathlen:1` (critical) |
| Key usage | `keyCertSign, cRLSign` (critical) |
| Subject key identifier | hash of the subject public key |
| On-disk storage | `/opt/raetia-deploy/data/pki/raetia-ca-root.pem` (public, 0644) + `.key.pem` (private, 0400) |
| Vault storage | OpenBao PKI engine `pki/` mount, imported from the on-disk material so the fingerprint matches byte-for-byte |
| Distribution | `GET /.well-known/raetia-ca-root.pem` with `Cache-Control: public, max-age=3600`, `X-Raetia-CA-Fingerprint-SHA256` header, and the fingerprint as `ETag` |

### 3.1 Why Ed25519 rather than RSA or ECDSA

- RFC 8410 standardises Ed25519 in PKIX (`id-Ed25519` OID `1.3.101.112`), so no profile deviation is required.
- Ed25519 produces 64-byte signatures and 32-byte public keys — small enough that the full material fits comfortably in log entries, QR codes, and database rows.
- Phase C QTSPs accepted for eIDAS 2.0 qualified seals can issue under Ed25519 subject to ETSI TS 119 312 algorithm catalogue; the catalogue currently includes Ed25519 / Ed448 as of its 2024 update.
- The same algorithm is already used throughout the custody substrate (OpenBao transit) and the counterparty-verifier path, removing one algorithm to manage and audit.

### 3.2 Fingerprint pinning as the trust model

Verifiers that need stronger assurance than "trust Raetia's TLS" are
instructed to pin the SHA-256 fingerprint of the Root CA certificate
DER bytes, published at the well-known endpoint. The fingerprint is
colon-separated uppercase hex, matching OpenSSL's canonical output. A
verifier that holds the pin can validate any Raetia leaf certificate
offline, forever, as long as the Root CA certificate remains in its
validity window.

Rotation of the Root CA is treated as a once-per-decade operation. A
rotation invalidates every outstanding tenant certificate issued under
the old root; it is executed as a Phase B · H plan, not operationally.
There is no CRL for the root itself.

### 3.3 Custody of the Root CA private key

- Local file on the production VPS at `0400 raetia:raetia`.
- Backed up in the password manager as a secure note labelled "Raetia Root CA private key · DO NOT ROTATE".
- Never transmitted off the host except for the one-time password-manager backup immediately after generation, after which the on-host backup file is `shred`-deleted.
- Phase C moves this key behind a hardware security module (HSM); the fingerprint stays constant through that migration, because the HSM re-attaches the existing key material.

---

## 4. Tenant certificates

### 4.1 Lifecycle

- Issued automatically at `POST /v1/keys` (Phase B · E1a Stage 2C).
- Validity: 2 years from issuance.
- Signing: Raetia Root CA via OpenBao PKI `pki/sign/tenant-signer` role.
- Revocation: Phase B · H will add CRL and OCSP; today there is no revocation list. Tenant compromise is handled by rotating the tenant's key, which produces a new certificate with a new serial; the old one expires naturally.

### 4.2 Subject encoding (ETSI EN 319 412-1)

The tenant certificate subject carries the legal-entity binding in the
form ETSI 319 412-1 defines for legal persons:

```
C                        = CH
O                        = Raetia Labs AG
OU                       = Tenant
CN                       = <legal_name>                   ; the tenant legal name
2.5.4.97 (organizationIdentifier)
                         = LEIXG-<lei>                    ; ETSI prefix + 20-char GLEIF LEI
```

- `C` is the country of issuance (CH for Phase B).
- `O` is Raetia Labs as the issuer organisation, not the tenant; this matches the semantics the ETSI profile expects.
- `CN` is the tenant's legal name as returned by GLEIF at tenant creation time. For sandboxes the CN carries the sandbox-owner legal name mirrored from the public anchor tenant.
- `OU = Tenant` is a stable marker so verifiers can distinguish tenant leaves from any future intermediates we introduce.
- `organizationIdentifier` carries `LEIXG-<lei>` — `LEIXG-` is the ETSI 319 412-1 prefix identifying the identifier as a GLEIF LEI issued by an LOU; `<lei>` is the 20-character alphanumeric LEI validated against GLEIF at tenant creation.

The subject order is stable at encoding because X.509 signs the DER bytes, not a canonical form. OpenBao's role template may reorder fields in display, but the signed TBSCertificate bytes carry the order built in `pki::build_tenant_tbs`.

### 4.3 Public key and signature

- Subject public key: Ed25519 (`1.3.101.112`), 32 raw bytes in the SPKI `subjectPublicKey` BIT STRING.
- Signature algorithm: Ed25519 (`1.3.101.112`), consistent with the root CA.
- The private key corresponding to the subject public key never leaves the OpenBao transit engine. Every signing operation goes through `transit/sign/<key-name>` with the service's scoped token.

### 4.4 Extensions

The Phase B · E1a tenant-signer role sets only the extensions necessary
for the one-level chain to validate:

| Extension | Value | Rationale |
| --- | --- | --- |
| Basic constraints | `CA:FALSE` | Tenant leaves cannot issue. |
| Key usage | `digitalSignature, nonRepudiation` | Signing of the provenance payload; non-repudiation surfaces the intent of the leaf. |
| Subject key identifier | hash of the subject public key | Standard. |
| Authority key identifier | hash of the Raetia Root CA's public key | Standard; links the leaf to its anchor. |

The following are documented as deliberately absent for Phase B · E1a:

- Extended key usage (EKU) — added in Phase C when pilots require specific usage scoping (e.g., document-signing-only).
- CRL distribution points — added with Phase B · H (revocation).
- Authority Information Access (OCSP / CA Issuers) — added with Phase B · H.
- Qualified Certificate Statement (QCS) extension (ETSI 319 412-5) — added when, and only when, the issuing chain is itself qualified. Attaching the QCS extension under a non-qualified issuer would be a misrepresentation.

---

## 5. Issuance flow

```
                 tenant creation (POST /v1/tenants)
                                │
                                ▼
                  Ed25519 keypair created in OpenBao
                       transit (transit/keys/tenant-<id>)
                                │
                                ▼
        POST /v1/keys → service builds TBSCertRequest
          using tenant's legal_name, C=CH, LEI
                                │
                                ▼
        Service posts the TBS bytes to OpenBao transit
          for signing with the tenant's own private key
                       — produces the CSR signature
                                │
                                ▼
        Assembled CSR PEM → OpenBao PKI tenant-signer role
          (/pki/sign/tenant-signer) issues the leaf
                                │
                                ▼
        Leaf PEM returned to the service, parsed,
          written to the keys table together with
          cert_info (serial, validity, fingerprint, …)
```

Two properties that matter for conformance:

1. **The tenant's private key is never exported** to construct the
   CSR. The CSR's self-signature is computed by OpenBao transit on the
   caller's behalf against bytes the service holds only transiently.
2. **The CA's private key is never touched by the service** process.
   The service holds the Root CA's public certificate (for the
   well-known endpoint and chain verification) but issuance goes
   through the OpenBao PKI engine, which holds the CA private key.

---

## 6. Verification flow

Any third party with the Raetia Root CA fingerprint can verify a Raetia
leaf without a network round-trip to Raetia. Three surfaces exist:

1. **CLI, offline.** `raetiactl ca verify --cert-file <leaf.pem> --ca-file <root.pem>` does parse → DN match → validity window → Ed25519 signature check using `ed25519-dalek`, same code path as the service. Exit code `2` on INVALID so scripts and CI can gate on it.
2. **CLI, over the well-known.** `raetiactl ca verify --cert-file <leaf.pem>` with no `--ca-file` fetches the Root CA from `/.well-known/raetia-ca-root.pem` on the configured service URL and then verifies offline.
3. **HTTP, unauthenticated.** `POST /v1/verify-cert-chain` with body `{cert_pem: "..."}` returns a JSON `{valid, reason?, leaf, ca}` object. Both `leaf` and `ca` carry a full parsed view: subject, issuer, serial, validity window, SHA-256 fingerprint, and `LEIXG-<lei>` when present. A single HTTP call tells the caller everything they need to render a trust decision in their own UI.

All three implementations are explicit about **not yet** performing:

- CRL or OCSP checks (Phase B · H)
- Path-length constraint checks (unnecessary at one-level depth; added with Phase C intermediates)
- Name-constraints enforcement (added with Phase C)
- EKU and policy-constraints enforcement (added when Phase C gives us something to enforce against)

---

## 7. Known gaps as of Stage 4

The following items are known-absent on the current live service.
Documented here so an assessor does not have to discover them:

1. **`organizationIdentifier` RDN on sandbox leaves.** The sandbox provisioning path currently does not populate `TenantCsrIdentity.lei` when building the CSR, so sandbox tenant certs have a valid subject but without the `LEIXG-<lei>` RDN. Public (non-sandbox) tenants populate it correctly. Tracked as a Phase B · E1a Stage 5 follow-up.
2. **No RFC 3161 timestamps on signing events.** Phase B · E2 (QTSP partnership for TSA tokens) is the designated remediation.
3. **No revocation list.** Phase B · H.
4. **On-disk CA private key.** Phase C (HSM migration).
5. **Non-qualified status.** Phase C (QVI or QTSP partnership) and Phase D (own accreditation) are the designated paths.

---

## 8. Smoke coverage

The Phase B · E1a Stage 4 smoke suite (see `scripts/smoke.sh`) exercises
the issuance → persistence → chain-verify path end to end on every
deploy to the live service:

- **Step 9** — `GET /.well-known/raetia-ca-root.pem` returns the PEM
  body with the expected fingerprint header, body hashes to the
  header, and the pinned CI fingerprint matches (when set).
- **Step 10.a** — Sentinel key row carries both `cert_pem` and parsed
  `cert_info`.
- **Step 10.b** — `POST /v1/verify-cert-chain` with the sentinel leaf
  returns `valid: true`, and the `ca.fingerprint_sha256` it reports
  matches the one served by step 9. A silent drift between the
  well-known endpoint and the verify endpoint is red.
- **Step 10.c** — A disposable foreign Ed25519 self-signed cert
  generated on the fly is correctly rejected.
- **Step 11** — Unparseable PEM returns `400` with a structured error
  body (`{error: "..."}`), confirming the input hygiene is distinct
  from a legitimate chain failure.

A `cli-smoke` tier covers the same surface via raetiactl so the public
HTTP shape and the CLI's local Ed25519 verification agree.

---

## 9. References

| Reference | Role |
| --- | --- |
| RFC 5280 | PKIX certificate and CRL profile |
| RFC 8410 | Ed25519 and Ed448 in PKIX (Algorithm IDs, SPKI shape) |
| RFC 8785 | JSON canonicalization (used in the provenance chain; adjacent to this document) |
| ETSI EN 319 412-1 | Subject identification in trust service certificates |
| ETSI EN 319 411-1 | Policy and security requirements for Trust Service Providers |
| ETSI EN 319 412-5 | Qualified certificate statements extension |
| ETSI TS 119 312 | Cryptographic suites applicable to qualified trust services |
| Regulation (EU) 2024/1183 | eIDAS 2.0 |
| Bundesgesetz über die elektronische Signatur (SR 943.03) | ZertES |
| GLEIF ROC Statement on LEI issuance | LEI governance |
| GLEIF ROC Statement on vLEI | vLEI governance (relevant for Phase B · E3) |

---

## 10. Change log for this document

- **2026-12-22** — initial version at Phase B · E1a Stage 4. Captures the issuance and verification flows that shipped with that stage; records the five known gaps in §7.
