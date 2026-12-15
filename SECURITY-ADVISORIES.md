# Security advisories — accepted risks (Phase A)

`cargo audit` runs on every CI build and fails on any warning not listed
below. Each entry here is an advisory we have reviewed, triaged as not
exploitable in our code path, and accepted for the Phase A PoC. Before
signing any customer pilot, every entry in this file is reviewed and the
risk acceptance refreshed.

The matching `--ignore` flags live in `.github/workflows/ci.yml` (audit
job). Keep the two lists in sync.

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
