// Playwright config for the demo-ui-smoke suite (Track N·N2d).
//
// The suite hits the live demo.raetia.swiss, which is HTTP basic_auth
// gated. Credentials come from env vars (DEMO_BASIC_AUTH_USER /
// DEMO_BASIC_AUTH_PASS) — the same secrets the HTTP-level demo-smoke
// uses. Running outside CI? Export them locally first; the suite
// refuses to run with them unset.
//
// Chromium only on purpose: we're smoke-testing the demo app's own
// JS, not browser compatibility. Firefox/Webkit matrix would triple
// CI minutes for ~zero added signal here.

import { defineConfig, devices } from "@playwright/test";

const user = process.env.DEMO_BASIC_AUTH_USER;
const pass = process.env.DEMO_BASIC_AUTH_PASS;
if (!user || !pass) {
  throw new Error(
    "demo-ui-smoke: DEMO_BASIC_AUTH_USER and DEMO_BASIC_AUTH_PASS must be set."
  );
}

export default defineConfig({
  testDir: "./tests",
  // Everything runs against production demo.raetia.swiss — no local
  // state to race on, so parallelise freely.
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
    // Basic auth is fed to every navigation. Playwright handles the
    // 401 challenge transparently so our tests can start on `/`.
    httpCredentials: { username: user, password: pass },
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
