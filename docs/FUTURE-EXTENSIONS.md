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

### 3.4 Signed business communications — anti-BEC / anti-impersonation

The $4B-per-year Business Email Compromise class of fraud is the same
primitive as the current product applied to a different payload. A
Raetia-anchored sender attaches a Raetia-signed header to every
outbound business email (or voice call set-up message). The receiver's
client renders a verification band: *"Verified · Novartis Treasury ·
LEI 549… · 47 previous verified messages from this sender, no gaps."*

The reverse is the actually-powerful signal: an unsigned message
purporting to come from a sender who has always signed before, flagged
yellow before the receiver reads a word of it. That catches the
lookalike-domain and compromised-mailbox variants that SPF/DKIM/DMARC
don't.

Raetia already has every primitive needed — tenant anchored to an
LEI, Ed25519 signatures over arbitrary bytes, offline verification
against a pinned Root CA. What it doesn't have is:

- A sender-side SMTP milter / sidecar.
- A receiver-side browser extension (Gmail, Outlook) or an MX gateway
  plugin.
- A searchable B2B directory of verified senders.

~90% backend reuse, ~10% new client-side code. Not a pivot; a vertical.

**Where this works** — regulated B2B: pharma, finance, treasury,
procurement. Buyer is CFO or CISO. Pain is real and expensive.

**Where it doesn't** — consumer anti-spam (Gmail already owns that
pipeline; receiver distribution is the gating constraint) and
telecom-wide robocall prevention (STIR/SHAKEN occupies the slot
already). Stay narrow: BEC for regulated B2B is the cut.

**Natural extension** — once BEC email is proven, the same pattern
covers voice (signed caller-ID attestation, consumed by phone apps on
the receive side). Harder because telecoms are involved; hold until
BEC email has pilots.

**Pitch sentence** that moves a buyer in one line:

> *"When your CFO asks whether that payment-instructions email from
> Novartis Treasury is really from Novartis Treasury, you should be
> able to answer yes in three seconds, with cryptographic proof,
> without picking up the phone. We let you do that — and we let
> Novartis be the one who signs, not us."*

Phase C or D feature set. Shares a sales motion with §3.1 (agent
identity) because the buyer there is also CISO-adjacent.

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

## 5. Parked — Gaia-X alignment (trigger: FIWARE DSC integration)

**Status: parked with a specific trigger, not an open question.**

Gaia-X (European federated-data-infrastructure initiative with its
own Trust Framework, GXDCH clearing house, and VC-based participant
credentials) overlaps with Raetia's identity-and-signing surface —
every Gaia-X participant needs a verifiable legal-entity identity
with an LEI binding and a public key, which is literally what a
Raetia tenant is. But the two systems live at different layers:
Gaia-X is about data federation and sovereignty, Raetia is about
sender authentication and provenance.

**The decision: do nothing for Gaia-X alignment until Raetia starts
integrating with the FIWARE Data Space Connector (DSC).** DSC is the
reference connector for FIWARE-aligned data spaces, which are
themselves adjacent-to / overlapping-with Gaia-X data spaces. The
moment Raetia is contributing a DSC integration — as the identity
source, the signing anchor, or as part of a dataspace-connector
bundle — Gaia-X buyers will ask whether our participant credentials,
DIDs, and compliance claims line up with the Gaia-X Trust Framework.
That is the time to answer, not before.

**What alignment would mean when we get there:**

- A thin interop layer: `/v1/verify-cert-chain` grows an alternate
  input shape that accepts a W3C Verifiable Credential (JSON-LD with
  a proof block) wrapping a Raetia leaf cert. Same chain verification,
  different envelope.
- `did:web` document per tenant, published alongside the GLEIF record
  pointer, that lists the Raetia-issued public key as a verification
  method. This lets Gaia-X participants reference the Raetia key by
  DID without us becoming a Gaia-X-native issuer.
- A short companion doc under `docs/eidas/` (likely
  `docs/eidas/gaia-x-interop.md`) explaining how a Gaia-X data space
  participant uses Raetia as their identity source and signing anchor,
  mapping each Gaia-X compliance claim to a Raetia-side surface.
- Only if a specific DSC integration partner asks for it: file for
  Gaia-X Digital Clearing House (GXDCH) conformity assessment. This
  is non-trivial and should ride a signed contract, not speculation.

**What alignment deliberately will NOT mean, in any scenario:**

- Rebuilding issuance around DID methods and VC lifecycle. Raetia
  stays X.509-rooted; Gaia-X envelope wraps Raetia output.
- Pursuing own Gaia-X Trust Framework participant-service-provider
  status. We serve Gaia-X participants; we are not a Gaia-X provider
  ourselves.

**Where this is tracked:** `/projects/.../areas/raetia-strategy.md`
carries the sequencing rule; this document carries the shape. When
Track N · N3 (FIWARE DSC adjacency work) reaches planning, re-read
this section before the first implementation decision.

---

## 6. What this document is NOT

- Not a product commitment.
- Not a roadmap entry.
- Not a pitch deck annex until the current product is shipped and the
  round is closed.
- Not an invitation for engineering work. See the roadmap in
  ARCHITECTURE §9 for what is actually being built.

Re-visit the sequencing rule in §1 before any of this becomes action.
