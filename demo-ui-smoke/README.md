# `demo-ui-smoke` — headless browser smoke of the demo UI

A Playwright suite that opens the live **demo.raetia.swiss**
and exercises the Track N·N2b NGSI-LD toggle end-to-end for every
scenario. It is **tier-B** of the demo smoke: the HTTP-level
`scripts/demo-smoke.sh` (tier-A) checks the Caddy site and the
`/demo-api` proxy; this suite checks the actual JavaScript behaviour
of the page.

The suite runs in CI on every push to `main` as the `demo-ui-smoke`
job (see `.github/workflows/ci.yml`). It can also run on your laptop
— that's the whole point of using Playwright instead of a bash script.

---

## 1. What the suite checks

For **each** of the four demo scenarios (`treasury`, `batch`,
`insurance`, `custody`):

1. The top-bar **"NGSI-LD · FIWARE"** toggle is present once the
   sandbox finishes provisioning.
2. Flipping it on shows the per-scenario banner, which must name
   the correct SDM entity type and extension context URL.
3. Pressing Sign issues `POST /demo-api/v1/sign` with
   `format: "ngsi-ld"`, `payload_json.type` = the scenario's SDM
   type (`Invoice`, `BatchRelease`, `ReinsuranceSettlement`,
   `Shipment`), and `contexts[]` carrying the scenario's
   `/ngsi-ld/context/<model>/v1` URL.
4. The response carries a `signed_entity` with the SDM shape
   (`@context` array, parties as Relationships to
   `urn:ngsi-ld:Organization:<LEI>` URNs, `raetiaSignature`
   Property with Ed25519 + RFC 8785 JCS).
5. The UI renders the `signed_entity` preview panel.
6. Verify → VALID verdict.
7. Tamper → verify → REJECTED verdict (proves JCS canonicalisation
   round-trips through the UI's rebuild path).

A separate test covers the toggle itself: starts from a cleared
state, confirms off-by-default, flips on, reloads, confirms the
mode survived via `localStorage`.

Adding a new scenario to `demo-site/index.html`? Add a matching row
to the `SCENARIOS` array at the top of `tests/demo-ui.spec.ts`.

---

## 2. Prerequisites

* Node 22+ (same as CI).
* The demo-site basic-auth credentials. Use the `demo-viewer`
  account from the Caddyfile. CI reads them from
  `DEMO_BASIC_AUTH_USER` / `DEMO_BASIC_AUTH_PASS` secrets; you want
  them in your shell too.
* Connectivity to `demo.raetia.swiss` and `api.raetia.swiss`
  (regular public internet is fine).

---

## 3. Running locally

```sh
cd demo-ui-smoke

# 1. One-time: install deps + chromium
npm install
npx playwright install chromium

# 2. Export basic auth creds (same user CI uses)
export DEMO_BASIC_AUTH_USER=demo-viewer
read -s DEMO_BASIC_AUTH_PASS && export DEMO_BASIC_AUTH_PASS
echo "user=[$DEMO_BASIC_AUTH_USER] passlen=${#DEMO_BASIC_AUTH_PASS}"
# passlen should be > 0; if it's 0 the password didn't get captured.

# 3. Run the suite
npx playwright test
```

### Useful variants

```sh
# Watch what the browser is doing (opens a real window)
npx playwright test --headed

# Interactive runner with timeline, pick-locator, rerun-on-save
npx playwright test --ui

# Step through under Playwright Inspector
PWDEBUG=1 npx playwright test --headed

# Filter by title fragment — e.g. just the treasury scenario
npx playwright test -g "treasury"

# Just the toggle test
npx playwright test -g "top-bar NGSI-LD toggle"

# After a failure — open the HTML report
npx playwright show-report
```

### Running against a non-prod URL

```sh
DEMO_URL=https://staging.raetia.swiss npx playwright test
```

The config honours `DEMO_URL` and falls back to
`https://demo.raetia.swiss`.

### Clean up when done

```sh
unset DEMO_BASIC_AUTH_USER DEMO_BASIC_AUTH_PASS
```

so creds don't leak into other shells.

---

## 4. Running in CI

Automatic on every push to `main` and on manual
`workflow_dispatch` runs. The job is gated to main because the
suite talks to production — we don't want branch PRs hammering it.

To trigger it manually:

```sh
gh workflow run ci.yml --ref main -F note="demo UI smoke rerun"
```

To tail results:

```sh
gh run list --branch main --workflow ci --limit 1
gh run watch   # or `gh run view --log-failed` on red
```

Failures upload the Playwright HTML report as a 7-day artefact
called `playwright-report`. Download via the Actions UI → the
failed run → Artifacts.

---

## 5. Common failure patterns

### `net::ERR_NAME_NOT_RESOLVED`

Local DNS flap. The browser couldn't resolve `demo.raetia.swiss`.
Nothing is wrong with the suite. CI has `retries: 2` so it usually
heals itself; locally just re-run.

### A test reports "received: visible" when a banner should be hidden

Playwright caught a CSS regression where something explicitly sets
`display:` in CSS, which overrides the HTML `[hidden]` attribute.
Fix the demo site, not the test — the right style for anything that
gets toggled via `.hidden = true/false` is to pair the base rule
with `.<class>[hidden] { display: none; }`.

### `201` expected on `/demo-api/v1/sign` but got `502`

The upstream `api.raetia.swiss` is unhealthy — almost always
OpenBao sealed after a reboot (see task #17). Unseal, then rerun.

### The signed_entity preview panel assertion fails

`sc.ngsiLd.build(d)` for that scenario got broken. The scenario in
`demo-site/index.html` probably lost or renamed a field the test is
expecting. Check the `SCENARIOS` row in the spec against the
scenario in the demo-site.

---

## 6. Design decisions

### Chromium only

We're smoking our own JS, not browser compatibility. Running
Firefox + Webkit would triple CI minutes for near-zero added signal.
Add other engines only when a partner specifically asks.

### Runs against production

A staging demo-site would need its own basic-auth creds and its own
sandbox tenants in OpenBao — cost without clear benefit, because
the whole point of the smoke is to catch what real viewers would
see. We run on main only, after `demo-smoke`, so a broken PR never
reaches here.

### Network-layer inspection of `/v1/sign`

We `page.waitForResponse()` the sign request instead of mocking it.
That way the suite proves the whole chain — demo UI →
`buildSignBody()` → Caddy proxy → raetia-service — not just the
front-end in isolation.

### Parallel execution across tests

Each scenario gets its own `test()` so a single break doesn't mask
the rest. All scenarios use their own sandbox tenant (provisioned
per basic-auth principal per visit), so there's no shared state to
race on.

---

## 7. Related docs

* `docs/ngsi-ld.md` — the service-side contract this suite verifies.
* `docs/BUILD-LOG.md` — Track N·N2d session entry for the design
  history.
* `scripts/demo-smoke.sh` — tier-A HTTP smoke, runs just before
  this one.
