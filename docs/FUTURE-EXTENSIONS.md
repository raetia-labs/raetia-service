# Future extensions — parked

> **Status: parked, not committed.** This document captures product
> directions Raetia could extend into *after* the currently intended
> product is shipped and an investor is secured. Nothing here is on
> the active roadmap. Re-read it when the preconditions (shipped
> product, closed round) are met, not before.

Sibling docs: [`ARCHITECTURE.md`](./ARCHITECTURE.md) is what the system
does today. [`BUILD-LOG.md`](./BUILD-LOG.md) is how it got there.
[`DEPLOY.md`](./DEPLOY.md) is the operator runbook. This document is
the only forward-looking-beyond-E4 piece in the tree.

---

## 1. The sequencing rule

The order is firm:

1. Finish the currently intended product (Phase B · E1a through E4 as
   scoped in ARCHITECTURE §9).
2. Close an investor round.
3. Then, and not before, open the question of expansion.

Pursuing the extensions below before step 2 is complete dilutes focus,
muddies the pitch, and widens the attack surface for diligence
questions about scope creep. They are here so they aren't lost, not so
they are picked up.

---

## 2. The product direction: identity for things that aren't people

The near-term opportunity that the current Raetia primitives extend
into most naturally is **identity and authentication for non-human
actors** — machines, services, AI agents, and natural persons acting
in an official role on behalf of a legal entity.

The passwordless-login space for humans logging into their own email
or bank is dominated by WebAuthn / passkeys, backed by Apple, Google,
and Microsoft. Raetia should not try to be a passkey replacement. The
UX anchor there is the operating system, and the market is saturated.

What the OS-vendor passkey story does **not** cover, and where Raetia
is already positioned:

- An AI agent making an API call on behalf of a company. Who is
  accountable? There is no user-present passkey ceremony for this.
- A machine-to-machine API request that should carry legal-entity
  provenance, not just a client-credentials JWT bound to no real-world
  principal.
- A natural person authenticating with a wallet-held credential that
  binds them to a specific role at a specific legal entity ("CFO of
  Lonza", "procurement authority ≤ €50k at Novartis") — the scope of
  what they are allowed to do flows from the credential, not from a
  password the relying party has to validate.

The ETSI 319 412-1 subject Raetia already puts in tenant certs
(`CN=<legal name>, O=<legal name>, C=CH,
organizationIdentifier=LEIXG-<LEI>`) is the correct starting shape for
all three.

---

## 3. Three extension surfaces

### 3.1 Agent and machine login — closest to shipping

The gap between "can sign an arbitrary payload" (what `/v1/sign` does
today) and "can authenticate a session to a relying party" is roughly:

- A challenge/response handshake endpoint on the relying party side
  (or a Raetia-provided verifier endpoint relying parties integrate
  against).
- Replay protection: nonce + timestamp window, audience binding.
- Session binding: issue a short-lived bearer token (or extend a
  mutual-TLS channel) once the challenge is signed.

That is two to four weeks of engineering on top of the Stage 3A
service. The surface is small; the use cases (AI-agent commerce,
service-account calls between regulated organisations, supply-chain
API hops) are current and unserved.

Serves as the Phase D headline when the time comes. Trust anchor is
the same Raetia Root CA pilots already pin.

### 3.2 vLEI OOR / ECR issuance — natural persons for legal entities

GLEIF's vLEI framework defines three credentials:

| Credential | Subject | Example |
| --- | --- | --- |
| vLEI | The entity itself | Lonza Group AG |
| OOR  | A named person in an official role | "Jane Doe, CFO of Lonza" |
| ECR  | A person in a contextual role | "Jane Doe, procurement authority ≤ €50k at Lonza" |

The human still logs into their everyday systems with their OS
passkey. What changes is **what they are then allowed to do**: the
scope of the action is bounded by the OOR or ECR credential their
employer issued them.

Raetia is well placed to be:

- The **issuer** of OOR and ECR credentials to people representing
  Raetia-registered tenants. A tenant already holds an LEI; the
  natural step is issuing scoped credentials downstream.
- The **verifier** when a counterparty presents one at an API
  boundary.

Phase B·E3 (vLEI partnership via a GLEIF QVI) in the current roadmap
is the technical bridge to this. It is on the committed roadmap for a
reason beyond this extension; it also happens to open this door.

### 3.3 EUDI wallet verifier endpoint — ride the mandate

eIDAS 2.0 mandates that every EU member state issue an EUDI wallet to
its citizens, with rollout through 2027. The wallet carries SD-JWT-VC
and mdoc credentials that any relying party can verify.

Most mid-market Swiss companies (and SMEs across the EU) will not
build their own OpenID4VP verifier. A hosted "Raetia Verify" endpoint
that:

- accepts a presented EUDI credential,
- validates signature, issuer, revocation and audience,
- returns a structured result (`valid: true, name: "…", age_over_18:
  true, issuing_ms: "DE"`)

is a modest product addition that rides a regulatory adoption curve
Raetia does not have to drive. Natural pricing: per-verification, with
volume tiers.

---

## 4. Honest counter-arguments

For completeness and so the pitch, when the time comes, is prepared
for them:

- **Passkeys for humans are a much larger market** than everything
  above combined. If the goal is revenue scale over strategic fit,
  this analysis aims at the smaller market.
- **The agent and machine identity space is moving fast.** Anthropic,
  OpenAI, Cloudflare, Auth0, and the model-provider platforms are all
  publishing primitives in this area. The window to be the first
  serious legal-entity-anchored option is real, but not permanent.
- **The vLEI OOR / ECR story depends on GLEIF QVI accreditation.**
  Accreditation is a 12-18 month path. Competitors building a
  wallet-first identity stack can move faster at lower assurance.
- **EUDI verifier is a thin service.** Margins compress fast once the
  market sees it as a commodity. First-mover matters more than feature
  breadth.

These do not reverse the direction; they do shape how it is pitched.

---

## 5. What this document is NOT

- Not a product commitment.
- Not a roadmap entry.
- Not a pitch deck annex until the current product is shipped and the
  round is closed.
- Not an invitation for engineering work. See the roadmap in
  ARCHITECTURE §9 for what is actually being built.

Re-visit the sequencing rule in §1 before any of this becomes action.
