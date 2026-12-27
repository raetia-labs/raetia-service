// Demo UI smoke (Track N·N2d).
//
// What this covers end-to-end:
//
//   * The Track N·N2b top-bar "NGSI-LD · FIWARE" toggle is present once
//     the sandbox finishes provisioning, and its checked state
//     round-trips through localStorage.
//
//   * Per-scenario banners render the right entity type + extension
//     context URL when the toggle is on. One per scenario.
//
//   * For each scenario, the Sign button issues a POST /v1/sign with
//     exactly the Track-N shape we document:
//       - format: "ngsi-ld"
//       - payload_json.type matches the scenario's SDM entity type
//       - contexts[] includes the scenario's /ngsi-ld/context/<model>/v1
//     and the server answers with a signed_entity whose @context carries
//     Raetia's extension URL + whose party fields are Relationships to
//     urn:ngsi-ld:Organization:<LEI> URNs — the SDM discipline the
//     service-side code is pinned to.
//
//   * Verify in NGSI-LD mode → VALID. Tamper → verify → REJECTED. Proves
//     JCS canonicalisation round-trips through the UI's buildVerifyBody
//     path, not just the raw-bytes path.
//
// Design notes:
//
//   * We intentionally run against production demo.raetia.swiss, not a
//     staging copy. The whole point is to catch regressions in the
//     deployed surface. The suite tolerates the 279-byte Caddy quirk
//     (task #18) because the browser receives the full response even
//     when curl doesn't.
//
//   * We talk to the API via the browser, not directly via fetch(), so
//     we observe exactly what a real viewer would see. The exception
//     is when we need to inspect request/response bodies — then we
//     attach a page.waitForResponse to pick it up from the network layer.
//
//   * Scenario data is kept in a table at the top of the file, mirroring
//     the SCENARIOS object in demo-site/index.html. Any new scenario
//     added to the demo needs a row here too.

import { expect, test } from "@playwright/test";

type Scenario = {
  tab: "treasury" | "batch" | "insurance" | "custody";
  sdmType: "Invoice" | "BatchRelease" | "ReinsuranceSettlement" | "Shipment";
  contextUrl: string;
  signerLei: string;
  verifierLei: string;
  tamperHint: RegExp;
  // rebuilds when the operator pressed Reset: lets us wait for a
  // visible marker before clicking Sign.
  signButtonMatcher: RegExp;
  verifyButtonMatcher: RegExp;
  tamperButtonMatcher: RegExp;
};

const SCENARIOS: Scenario[] = [
  {
    tab: "treasury",
    sdmType: "Invoice",
    contextUrl: "https://api.raetia.swiss/ngsi-ld/context/invoice/v1",
    signerLei: "5493007HIVTX6SY6XD66", // Novartis AG
    verifierLei: "549300EFW4H2TCZ71055", // Lonza Group AG
    tamperHint: /amount/i,
    signButtonMatcher: /signs the authorisation/i,
    verifyButtonMatcher: /verifies the authorisation/i,
    tamperButtonMatcher: /changes the amount/i,
  },
  {
    tab: "batch",
    sdmType: "BatchRelease",
    contextUrl:
      "https://api.raetia.swiss/ngsi-ld/context/batch-release/v1",
    signerLei: "549300EFW4H2TCZ71055", // Lonza
    verifierLei: "5493007HIVTX6SY6XD66", // Novartis
    tamperHint: /purity/i,
    signButtonMatcher: /signs the release/i,
    verifyButtonMatcher: /verifies the certificate/i,
    tamperButtonMatcher: /changes the purity/i,
  },
  {
    tab: "insurance",
    sdmType: "ReinsuranceSettlement",
    contextUrl:
      "https://api.raetia.swiss/ngsi-ld/context/reinsurance-settlement/v1",
    signerLei: "529900QVNRBND50TXP03", // Zurich
    verifierLei: "529900PS9YW3YY29F326", // Swiss Re
    tamperHint: /iban|redirect/i,
    signButtonMatcher: /signs the settlement/i,
    verifyButtonMatcher: /verifies the settlement/i,
    tamperButtonMatcher: /redirects the payment/i,
  },
  {
    tab: "custody",
    sdmType: "Shipment",
    contextUrl:
      "https://api.raetia.swiss/ngsi-ld/context/shipment/v1",
    signerLei: "529900VSEKBY7TMPP349", // Clariant
    verifierLei: "549300CJIDHZBCKJ7T95", // Nestlé
    tamperHint: /quantity/i,
    signButtonMatcher: /signs the chain-of-custody/i,
    verifyButtonMatcher: /verifies the record/i,
    tamperButtonMatcher: /forges the shipment quantity/i,
  },
];

// Wait for the sandbox chip to show — that's what gates the toggle too.
async function waitForSandboxReady(page: import("@playwright/test").Page) {
  await expect(page.locator("#sandbox-chip")).toBeVisible({ timeout: 20_000 });
  await expect(page.locator("#ngsi-toggle-wrap")).toBeVisible();
}

// Switch the global NGSI-LD toggle on (or off). The underlying
// <input id="ngsi-toggle"> is a visually-hidden checkbox (0×0,
// opacity:0, pointer-events:none) — the styled pill label around it is
// the real hitbox. Playwright's .click() / .setChecked() on the input
// times out trying to make it visible; the right action is to click
// the label wrap and let the native HTML label→input association flip
// the checkbox for us.
async function setNgsiToggle(
  page: import("@playwright/test").Page,
  on: boolean
) {
  const toggle = page.locator("#ngsi-toggle");
  if ((await toggle.isChecked()) !== on) {
    await page.locator("#ngsi-toggle-wrap").click();
  }
  await expect(toggle).toBeChecked({ checked: on });
}

test.describe.configure({ mode: "parallel" });

// Playwright keeps one BrowserContext per worker; cookies AND localStorage
// survive across tests on that worker. Clear both before each test so a
// previous run's "NGSI-LD on" doesn't poison the one that's expecting
// the default off state. clearCookies() alone is not enough.
test.beforeEach(async ({ context, page }) => {
  await context.clearCookies();
  // We need a page open on the origin before we can touch its localStorage.
  // Navigate to about:blank first so goto("/") below is always the first
  // "real" navigation of the test, and then clear storage via init script
  // that fires on every navigation to demo.raetia.swiss.
  await context.addInitScript(() => {
    try { localStorage.clear(); sessionStorage.clear(); } catch {}
  });
});

test.describe("demo UI — top-bar NGSI-LD toggle (Track N·N2b)", () => {
  test("renders once the sandbox is up and persists across reloads", async ({
    page,
  }) => {
    await page.goto("/");
    await waitForSandboxReady(page);

    const toggle = page.locator("#ngsi-toggle");
    // Default is OFF (banners hidden).
    await expect(toggle).not.toBeChecked();
    await expect(page.locator(".ngsi-banner").first()).toBeHidden();

    // Flip ON → every scenario's banner carries the right SDM type and
    // context URL. Only the active tab's scenario is painted (the
    // inactive ones have display:none on .scenario), so we switch tabs
    // before asserting visibility. That also exercises the tab switcher.
    await setNgsiToggle(page, true);
    for (const sc of SCENARIOS) {
      await page.locator(`[data-scenario="${sc.tab}"]`).click();
      const banner = page
        .locator(`#scenario-${sc.tab}`)
        .locator(".ngsi-banner");
      await expect(banner).toBeVisible();
      await expect(banner).toContainText(sc.sdmType);
      await expect(banner).toContainText(sc.contextUrl);
    }

    // Reload — state must survive the trip through localStorage.
    await page.reload();
    await waitForSandboxReady(page);
    await expect(page.locator("#ngsi-toggle")).toBeChecked();
    await expect(
      page.locator("#scenario-treasury").locator(".ngsi-banner")
    ).toBeVisible();

    // Clean up so other tests start from a known-off state.
    await setNgsiToggle(page, false);
  });
});

// One parameterised test per scenario. Keeps failures narrow — if
// Insurance breaks, we don't lose Treasury/Batch/Custody signal.
for (const sc of SCENARIOS) {
  test.describe(`demo UI — ${sc.tab} (${sc.sdmType}) in NGSI-LD mode`, () => {
    test("sign → verify → tamper → verify emits SDM-shaped entity", async ({
      page,
    }) => {
      await page.goto("/");
      await waitForSandboxReady(page);

      await setNgsiToggle(page, true);
      // Make sure the scenario's own tab is active.
      await page.locator(`[data-scenario="${sc.tab}"]`).click();

      const scope = page.locator(`#scenario-${sc.tab}`);

      // Capture the sign request / response at the network layer so we
      // can inspect the body shape. The demo UI calls /demo-api/v1/sign
      // (Caddy reverse-proxies to api.raetia.swiss with X-Raetia-Key
      // injected server-side).
      const signResponsePromise = page.waitForResponse(
        (r) =>
          r.url().endsWith("/demo-api/v1/sign") && r.request().method() === "POST"
      );

      await scope.locator("button", { hasText: sc.signButtonMatcher }).click();
      const signResponse = await signResponsePromise;
      expect(signResponse.status()).toBe(201);

      // 1. Request shape — exactly what Track N·N2b documents.
      const reqBody = JSON.parse(signResponse.request().postData() ?? "{}");
      expect(reqBody.format).toBe("ngsi-ld");
      expect(reqBody.payload_json?.type).toBe(sc.sdmType);
      expect(reqBody.contexts).toContain(sc.contextUrl);

      // 2. Response shape — SDM discipline.
      const body = await signResponse.json();
      expect(typeof body.signature_b64).toBe("string");
      const entity = body.signed_entity;
      expect(entity, "expected signed_entity on NGSI-LD path").toBeTruthy();
      expect(entity.type).toBe(sc.sdmType);
      expect(entity.id).toMatch(
        new RegExp(`^urn:ngsi-ld:${sc.sdmType}:`)
      );

      // @context carries NGSI-LD core + core Raetia + scenario extension.
      expect(Array.isArray(entity["@context"])).toBe(true);
      expect(entity["@context"][0]).toMatch(/ngsi-ld-core-context/);
      expect(entity["@context"]).toContain(
        "https://api.raetia.swiss/ngsi-ld/context/v1"
      );
      expect(entity["@context"]).toContain(sc.contextUrl);

      // Parties as Relationships to Organization URNs. Different
      // scenarios use different field names (customer/provider vs
      // manufacturer/customer vs cedent/reinsurer vs origin/destination).
      // Rather than special-case each, assert we find at least two
      // Relationships pointing at the scenario's expected LEIs.
      const orgUrns = Object.values(entity).flatMap((v: unknown) => {
        if (
          typeof v === "object" &&
          v !== null &&
          (v as { type?: string }).type === "Relationship"
        ) {
          const obj = (v as { object?: string }).object;
          if (typeof obj === "string" && obj.startsWith("urn:ngsi-ld:Organization:")) {
            return [obj];
          }
        }
        return [];
      });
      expect(orgUrns, "every party should be an Organization URN").toEqual(
        expect.arrayContaining([
          `urn:ngsi-ld:Organization:${sc.signerLei}`,
          `urn:ngsi-ld:Organization:${sc.verifierLei}`,
        ])
      );

      // raetiaSignature Property with the fields we document.
      const sig = entity.raetiaSignature;
      expect(sig?.type).toBe("Property");
      expect(sig.value.algorithm).toBe("Ed25519");
      expect(sig.value.canonicalization).toBe("RFC8785-JCS");
      expect(typeof sig.value.signatureB64).toBe("string");
      expect(typeof sig.value.eventSeq).toBe("number");

      // 3. UI side — signed_entity preview rendered.
      await expect(
        scope.locator(".ngsi-signed-entity pre")
      ).toContainText('"type": "' + sc.sdmType + '"');

      // 4. Verify → VALID.
      await scope
        .locator("button", { hasText: sc.verifyButtonMatcher })
        .click();
      await expect(scope.locator(".verdict-big.ok")).toBeVisible({
        timeout: 15_000,
      });

      // 5. Tamper → Verify → REJECTED (JCS canonicalisation round-trip).
      await scope
        .locator("button", { hasText: sc.tamperButtonMatcher })
        .click();
      await scope
        .locator("button", { hasText: sc.verifyButtonMatcher })
        .click();
      await expect(scope.locator(".verdict-big.bad")).toBeVisible({
        timeout: 15_000,
      });
    });
  });
}
