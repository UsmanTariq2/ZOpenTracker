// Run through `zig build webui-e2e` with ZOT_BROWSER pointing to a Chromium executable.
import { chromium } from "playwright-core";
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import process from "node:process";

const url = process.argv[2];
const token = readFileSync(0, "utf8").trim();
const browser = await chromium.launch({executablePath: process.env.ZOT_BROWSER, headless: true});
try {
  const page = await browser.newPage();
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  page.setDefaultTimeout(5000);
  const button = (name: string) => page.getByRole("button", { name, exact: true });
  await page.goto(url);
  await page.getByLabel("Administrator token").fill(token);
  await button("Connect").click();
  await page.getByText("Ready", {exact: true}).waitFor();
  // No JSON, Unix time or 2^32-1 for "no limit".
  async function readable(where: string) {
    const cells = await page.locator(where + " td").allInnerTexts();
    assert.deepEqual(cells.filter(text => /[{}]|^\d{10}$/.test(text)), []);
  }
  for (const link of await page.locator("nav button").all()) {
    if (await link.textContent() === "Overview") continue;
    const response = page.waitForResponse(res => res.url().includes("/admin/v1/"));
    await link.click();
    assert.equal((await response).status(), 200);
    await page.locator("#view table, #view pre, #view p").first().waitFor();
    assert.equal(await page.locator('[role="alert"]').count(), 0);
    await readable("#view");
  }
  await button("Users").click();
  await button("Create user").click();
  await page.locator("dialog input").fill("ui-browser");
  page.once("dialog", d => d.accept());
  await button("Review change").click();
  await page.getByText("ui-browser", {exact: true}).waitFor();
  async function inspect(name: string) {
    await button(name).first().click();
    await page.locator("dialog.inspector table").first().waitFor();
    assert.equal(await page.locator('dialog [role="alert"]').count(), 0);
    await readable("dialog");
    await button("Close").click();
  }
  for (const link of ["Totals", "Ratio", "Bonus", "Limits"]) await inspect(link);
  await button("Torrents").click();
  await inspect("Details");
  await inspect("Totals");

  // Fresh instances have no anomaly evidence. Isolate this fixture from real
  // management writes and exercise both the list and its detail dialog.
  await page.route("**/admin/v1/anomalies?*", route => route.fulfill({
    json: {ok: true, anomalies: [{id: 5, kind: "test", evidence: {sequence: 7}, first_seen_at: 1798117619}], next_cursor: null}
  }));
  await page.route("**/admin/v1/anomalies/5", route => route.fulfill({
    json: {ok: true, anomaly: {id: 5, kind: "test", evidence: {sequence: 7}, first_seen_at: 1798117619}}
  }));
  await button("Anomalies").click();
  await page.locator("#view dt", {hasText: "sequence"}).waitFor();
  await page.locator('#view [title^="1798117619 = "]').waitFor();
  await readable("#view");
  await inspect("Evidence");
  await page.unrouteAll();

  await button("Passkeys").click();
  async function change(name: string, data: Record<string, string>, path: string) {
    await button(name).click();
    for (const [field, value] of Object.entries(data))
      await page.locator('dialog input[name="' + field + '"]').fill(value);
    const response = page.waitForResponse(res =>
      res.url().endsWith("/admin/v1/" + path) && res.request().method() === "POST");
    page.once("dialog", d => d.accept());
    await button("Review change").click();
    const result = await response;
    assert.equal(result.ok(), true, name + " returned " + result.status());
    return await result.json() as {credential: {id: number}};
  }
  async function dismissSecret() {
    await page.locator("dialog .secret").waitFor();
    const secret = await page.locator("dialog .secret").textContent();
    assert.ok(secret && /^[0-9a-f]{64}$/.test(secret));
    await button("Done").click();
    await page.locator("dialog").waitFor({state: "detached"});
    assert.equal((await page.locator("body").innerText()).includes(secret), false);
  }
  await change("Issue passkey", {user: "ui-browser"}, "user-passkeys");
  await dismissSecret();
  const issued = await change("Rotate passkey",
    {user: "ui-browser", grace_seconds: "60"}, "user-passkey-rotate");
  await dismissSecret();
  const credential_id = String(issued.credential.id);
  await change("Set expiration", {credential_id, expires_in_seconds: "3600"}, "user-passkey-expire");
  await page.locator("dialog").waitFor({state: "detached"});
  await change("Revoke passkey", {credential_id}, "user-passkey-revoke");
  await page.locator("dialog").waitFor({state: "detached"});

  await page.setViewportSize({width: 390, height: 844});
  await button("Bans").click();
  await button("Next").click();
  await page.getByText("Page 2").waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await button("Previous").click();
  await page.getByText("Page 1").waitFor();
  await button("Sign out").click();
  await page.getByLabel("Administrator token").waitFor();
  assert.equal(await page.locator("table").count(), 0);
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
  assert.deepEqual(errors, []);
  console.log("Browser login, navigation, detail views, user creation, passkey lifecycle, mobile paging and sign-out passed.");
} finally {
  await browser.close();
}
