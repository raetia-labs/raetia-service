# Security advisories — accepted risks (Phase A)

`cargo audit` and Trivy both run on every CI build and fail on any
finding not listed below. Each entry here is an advisory we have
reviewed, triaged as not exploitable in our code path, and accepted for
the Phase A PoC. Before signing any customer pilot, every entry in this
file is reviewed and the risk acceptance refreshed.

- cargo audit ignores live in `.github/workflows/ci.yml` (audit job).
- Trivy image-scan ignores live in `.trivyignore` at the repo root.

Keep those files and this file in sync.

---

# Container image (Trivy)

## CVE-2026-136270 — glibc 2.36-9+deb12u14 (libc6)

**What:** privilege escalation in AT_SECURE programs via the
`OUTPUT_CHARSET` environment variable.

**How we pull it:** base image `gcr.io/distroless/cc-debian12:nonroot`.
Fixed upstream in `2.36-9+deb12u15`; the distroless image has not yet
been rebuilt with it.

**Why it is acceptable here:** the vulnerability requires a setuid
binary to be executed with attacker-controlled environment. Our image
contains no setuid binaries, and the service runs as the unprivileged
`nonroot` user. There is no process in the container that becomes
AT_SECURE on exec.

**Re-evaluate when:** distroless publishes a rebuilt image containing
the patched glibc; we drop the ignore and let the scan pass clean.

---

## CVE-2026-84782 — openssl 3.0.20-1~deb12u2 (libssl3)

**What:** information disclosure via DTLS handshake retransmission.

**How we pull it:** base image `gcr.io/distroless/cc-debian12:nonroot`.
Fixed upstream in `3.0.22-1~deb12u2`; the distroless image has not yet
been rebuilt with it.

**Why it is acceptable here:** the service never terminates DTLS. TLS
termination for inbound traffic is done by Caddy (plain TLS, not DTLS).
The Rust HTTP/DB stack (reqwest / sqlx / rustls) does TCP+TLS only. The
vulnerable DTLS code path is linked but never entered.

**Re-evaluate when:** distroless publishes a rebuilt image containing
the patched openssl.

---

# Rust dependencies (cargo audit)

---

## RUSTSEC-2026-0620 — curve25519-dalek 4.1.3

**What:** AVX-512 scalar-multiplication arithmetic bug.

**How we pull it:** transitive via `ed25519-dalek 2.x`, which we use for
local Ed25519 signature verification in `/v1/verify-signature`.

**Why it is acceptable here:** our Ed25519 verification path does not
feed attacker-controlled scalars into AVX-512 vector operations. We only
call `VerifyingKey::verify()` with `(public_key, message, signature)`
tuples where the public key is loaded from our trusted keys table. The
bug is in a path we do not exercise.

**Re-evaluate when:** `ed25519-dalek` releases with `curve25519-dalek >= 5.1`.

---

## RUSTSEC-2026-0459 — libsqlite3-sys 0.30.1

**What:** CVE in the bundled C SQLite.

**How we pull it:** transitive via `sqlx`.

**Why it is acceptable here:** we build `sqlx` with the `postgres`
backend only; the `sqlite` backend is feature-gated off. The vulnerable
code is linked but never called.

**Re-evaluate when:** `sqlx` picks up `libsqlite3-sys >= 0.39`, or we add
a SQLite-backed feature.

---

## RUSTSEC-2023-0071 — rsa 0.9.10 (Marvin)

**What:** potential private-key recovery via a timing side-channel
("Marvin attack") in constant-time RSA decryption.

**How we pull it:** transitive via `sqlx` Postgres authentication
(SCRAM-SHA-256 fallback / MD5-password paths).

**Why it is acceptable here:** we authenticate to Postgres with a fixed
service password provisioned at container start, over a local Docker
network. There is no attacker-chosen ciphertext in the auth path; the
timing oracle has nothing to probe.

**Re-evaluate when:** `rsa 0.10` (patched) is stable and the upstream
ecosystem picks it up.

---

## RUSTSEC-2026-0543 — chrono 0.4.46

**What:** unmaintained warning. No security fix exists upstream.

**How we pull it:** direct and transitive.

**Why it is acceptable here:** chrono is still in widespread production
use and there is no CVE associated with this advisory. Flag is a
maintenance signal, not an active vulnerability.

**Re-evaluate when:** we migrate to `jiff` as the standard time crate,
or chrono publishes a fixed/maintained release.

---

## RUSTSEC-2024-0370 — proc-macro-error 1.0.4

**What:** unmaintained warning. The crate has been unmaintained since
2024 and the author has not published a successor. No CVE is attached;
this is a maintenance signal, not an active vulnerability.

**How we pull it:** transitive, through `utoipa 4`'s derive-macro
infrastructure. Phase C·P1 added `utoipa` to the dependency graph so
the service can publish an OpenAPI 3.1 document at `/openapi.json`.
`utoipa-swagger-ui` is deliberately NOT a dependency (it bundles a
vulnerable `zip` crate at build time); we serve a hand-written
`/docs` page instead.

**Why it is acceptable here:** `proc-macro-error` runs only at compile
time inside the `utoipa` derive macros. It does not reach any code
path executed by the running service. The unmaintained status
reflects that the Rust proc-macro ecosystem has largely migrated to
`proc-macro-error2` and newer `syn::Error`-based patterns; the
underlying macro behaviour is stable.

**Re-evaluate when:** `utoipa` cuts a release that drops the
`proc-macro-error` dependency in favour of `proc-macro-error2` or a
`syn::Error`-only path. Upstream tracking issue:
<https://github.com/juhaku/utoipa/issues>.

---

## How to add or remove an entry

1. Run `cargo audit` locally and capture the advisory id.
2. Decide whether the vulnerable code path is reachable from our
   service. If it is, fix it — do not add it here.
3. If it is not reachable, add an entry above explaining **what**,
   **how we pull it**, **why it is acceptable here**, and the condition
   that will make us re-evaluate.
4. Add the matching `--ignore RUSTSEC-xxxx-xxxx` flag to the audit step
   in `.github/workflows/ci.yml`.
5. Open a PR; the audit must pass clean in CI before merge.
