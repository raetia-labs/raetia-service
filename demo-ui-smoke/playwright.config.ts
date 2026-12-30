// Playwright config for the demo-ui-smoke suite (Track N·N2d).
//
// Phase C·P2 (2026-12-30): demo.raetia.swiss is now PUBLIC. basic_auth
// has been dropped. Playwright no longer needs DEMO_BASIC_AUTH_USER /
// DEMO_BASIC_AUTH_PASS to reach the site. Each test still gets a fresh
// BrowserContext (Playwright's default), which means a fresh
// localStorage — so each test's first page load triggers a new
// X-Demo-User UUID and each test is isolated in its own sandbox
// tenant on the service side.
//
// Chromium only on purpose: we're smoke-testing the demo app's own
// JS, not browser compatibility. Firefox/Webkit matrix would triple
// CI minutes for ~zero added signal here.

import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  // Everything runs against production demo.raetia.swiss — no local
  // state to race on, so parallelise freely. Each Playwright worker
  // gets its own BrowserContext, which gives it its own localStorage
  // and therefore its own X-Demo-User UUID → its own sandbox tenant.
  fullyParallel: true,
  // In CI, fail the run if any .only() got left in by accident.
  forbidOnly: !!process.env.CI,
  // Prod flakes recover a lot of the time; two quick retries in CI
  // keeps noise down without masking real breakage.
  retries: process.env.CI ? 2 : 0,
  // The demo API round-trips can take a few seconds on cold tenants.
  timeout: 60_000,
  expect: {
    timeout: 10_000,
  },
  reporter: [
    ["list"],
    ["html", { outputFolder: "playwright-report", open: "never" }],
  ],
  use: {
    baseURL: process.env.DEMO_URL ?? "https://demo.raetia.swiss",
    // No httpCredentials — demo.raetia.swiss is public since Phase C·P2.
    // Tracing + screenshots + videos on failure only — these inflate
    // artefact size but are invaluable when a flake sneaks in.
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
    // Pretend to be our own CI account so audit logs make sense.
    userAgent:
      "raetia-demo-ui-smoke/1 (+https://github.com/raetia-labs/raetia-service)",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
});
