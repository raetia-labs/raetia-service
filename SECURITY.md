# Security policy

## Reporting a vulnerability

Please email **developer@chayus.com** with:

- a description of the issue,
- steps to reproduce (or a minimal PoC),
- the affected version or commit,
- your disclosure preferences.

We acknowledge within **2 business days** and aim to resolve critical issues
within **30 days**. We will credit reporters in the release notes if they wish.

Please do **not** open a public GitHub issue for security vulnerabilities, and
do not include exploit details in the initial email. We will ask for them
after acknowledgment.

## Supply-chain controls

Every commit to `main` runs through the following before anything is deployed:

- **`cargo audit`** against the RustSec advisory database — fails the build
  on any warning-level or above advisory.
- **Trivy** scan of the built container image — fails on `HIGH` or `CRITICAL`
  OS and library vulnerabilities (fixed versions available).
- **Cosign** keyless signing of the image via Sigstore, backed by the GitHub
  OIDC identity of this repository and recorded in the public Rekor
  transparency log. Anyone can verify the published image was built by this
  repository with:
  ```
  cosign verify ghcr.io/raetia-labs/raetia-service:latest \
    --certificate-identity-regexp "^https://github.com/raetia-labs/raetia-service" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```
- **Dependabot** opens weekly PRs for Rust crates, GitHub Actions and the
  Dockerfile base image.

## Deployment hygiene

The service container runs as a non-root user from a distroless base image
with no shell. The host VPS runs Ubuntu LTS with unattended-upgrades, UFW
restricted to 22/80/443, fail2ban, and a separate cloud-level firewall at
Infomaniak. See
[`raetia-deploy/bootstrap`](https://github.com/raetia-labs/raetia-deploy/tree/main/bootstrap)
for the exact hardening steps.

## Supported versions

Pre-incorporation. No released versions yet. The `main` branch is the only
supported line during Phase A.
