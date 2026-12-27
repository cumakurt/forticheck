// Run from the repository root after the frontend build. Uses an isolated SQLite DB.
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright-core");
const assert = require("node:assert/strict");
const { execFileSync, spawn } = require("node:child_process");
const { once } = require("node:events");
const { readFileSync } = require("node:fs");
const python = process.env.PYTHON || ".venv/bin/python";
const server = spawn(
  python,
  [
    "-u",
    "-c",
    `
import socket, tempfile, uvicorn
from pathlib import Path
from forticheck.portal.app import create_app
from forticheck.portal.store import connect, account
with tempfile.TemporaryDirectory() as root, socket.socket() as sock:
    path = Path(root)/'browser.sqlite'
    app = create_app(path, scheduler=False)
    with connect(path, write=True) as db:
        account(db, 'cli', 'tester', 'admin', 'local browser fixture', True)
        account(db, 'cli', 'reader', 'viewer', 'local browser fixture', True)
    sock.bind(('127.0.0.1',0))
    print(sock.getsockname()[1])
    uvicorn.Server(uvicorn.Config(app,log_level='error')).run(sockets=[sock])
`,
  ],
  { stdio: ["ignore", "pipe", "inherit"] },
);
async function run() {
  let browser, page;
  try {
    const [port] = await Promise.race([
      once(server.stdout, "data"),
      once(server, "exit").then(() => {
        throw Error("Server failed");
      }),
    ]);
    browser = await chromium.launch({
      executablePath: process.env.CHROMIUM || "/usr/bin/chromium",
      headless: true,
    });
    page = await browser.newPage({ viewport: { width: 1360, height: 920 } });
    const errors = [];
    page.on("request", (request) => {
      if (new URL(request.url()).pathname.startsWith("/api/compliance")) errors.push(request.url());
    });
    page.on("pageerror", (e) => errors.push(String(e)));
    page.setDefaultTimeout(18000);
    await page.goto("http://127.0.0.1:" + port.toString().trim());
    const button = (name, root = page) => root.getByRole("button", { name, exact: true });
    const nav = (name) => button(name, page.locator("aside")).click();
    const loginCode = page.locator('main.login input[name="code"]');
    async function submitCredentials(name) {
      await page.fill('main.login input[name="name"]', name);
      await page.fill('main.login input[name="password"]', "local browser fixture");
      assert.equal(await loginCode.count(), 0);
      await button("Oturum aç").click();
    }
    await submitCredentials("tester");
    await page.getByText("v2.0.0").waitFor();
    const conf = readFileSync("tests/samples/rule_review.conf");
    async function upload(name) {
      await button("Yedek yükle", page.locator("header")).click();
      await page.fill('dialog [name="name"]', name);
      await page.locator('dialog [name="backup"]').setInputFiles({
        name: "sample.conf",
        mimeType: "text/plain",
        buffer: conf,
      });
      await page.locator('dialog [name="metadata_file"]').setInputFiles("governance.example.yaml");
      await page.locator("dialog button[type=submit]").click();
      await button("Kural denetimi").waitFor();
    }
    await upload("Branch");
    await upload("Branch-2");
    await upload("Branch");
    await nav("Cihazlar");
    await button("Branch-2").waitFor();
    await button("Branch").click();
    await page.getByText("Analiz arşivi · 2", { exact: true }).waitFor();
    assert.equal(await page.locator("tbody tr").count(), 2);
    await button("Aç").last().click();
    await page.locator(".inspect-stat .fc-mark").first().waitFor();
    assert.equal(await page.locator(".inspect-stats .inspect-stat .fc-mark").count(), 6);
    assert.ok((await page.locator(".downloads button .fc-mark").count()) >= 5);
    await button("Kural denetimi").click();
    await button("Karar çakışması · 1").click();
    await page.locator("details.finding summary").click();
    await page
      .getByText(/Karar çakışması · #1/)
      .first()
      .waitFor();
    await button("Bulgular").click();
    const techniqueLink = page.locator("a.mitre-link").first();
    await techniqueLink.waitFor();
    assert.equal(await techniqueLink.getAttribute("target"), "_blank");
    assert.ok((await techniqueLink.getAttribute("href")).startsWith("https://attack.mitre.org/techniques/"));
    const tacticLink = page.locator("a.tactic-link").first();
    await tacticLink.waitFor();
    assert.equal(await tacticLink.getAttribute("target"), "_blank");
    assert.ok((await tacticLink.getAttribute("href")).startsWith("https://attack.mitre.org/tactics/"));
    await button("Bitiş tarihleri").click();
    await page.getByText("2025-05-02 local").first().waitFor();
    await button("SD-WAN").click();
    await page.getByText("wan2", { exact: true }).waitFor();
    assert.equal(await page.getByRole("button", { name: /uyumluluk/i }).count(), 0);
    await button("Kullanıcılar", page.locator("aside")).waitFor();
    for (const hash of ["#/compliance", "#/compliance/governance"]) {
      await page.evaluate((hash) => {
        location.hash = hash;
      }, hash);
      await page.waitForURL("**/#/overview");
      await page.getByRole("heading", { name: "Cihaz karşılaştırması" }).waitFor();
    }
    await nav("Analizler");
    await button("Tüm cihazları göster").click();
    await page.getByText("Analiz arşivi · 3", { exact: true }).waitFor();
    await page.locator("aside .profile button").click();
    await submitCredentials("reader");
    await button("Analizler", page.locator("aside")).waitFor();
    assert.equal(
      await page
        .locator("aside")
        .getByRole("button", { name: /Uyumluluk|Kullanıcılar|Denetim kaydı|Görünüm/ })
        .count(),
      0,
    );
    await page.setViewportSize({ width: 390, height: 844 });
    await page.locator("header .mobile").click();
    await nav("Cihazlar");
    await page.getByRole("heading", { name: "Cihaz karşılaştırması" }).waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.setViewportSize({ width: 1360, height: 920 });
    await page.locator("aside .profile button").click();
    await submitCredentials("tester");
    await page.getByRole("button", { name: "Yedek yükle" }).click();
    await page.fill('dialog [name="name"]', "FirmwareFW");
    await page.locator('dialog [name="backup"]').setInputFiles("sample_fortigate_all_findings.conf");
    await page.locator("dialog button[type=submit]").click();
    await page.locator(".section-nav").waitFor();
    const detailId = page.url().match(/analyses\/(\d+)/)[1];
    const executive = await page.request.get(
      new URL("/api/analyses/" + detailId + "/files/html?lang=tr&profile=executive", page.url()).toString(),
    );
    assert.ok(executive.ok());
    assert.ok((await executive.text()).includes("Yönetici özeti"));
    await page.setViewportSize({ width: 390, height: 844 });
    const mobileNav = page.locator(".section-nav select");
    await mobileNav.waitFor();
    await mobileNav.selectOption("findings");
    await page.locator("a.mitre-link").first().waitFor();
    await page.evaluate(() => window.scrollTo(0, 1000));
    assert.ok((await mobileNav.boundingBox()).y < 70);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.setViewportSize({ width: 1360, height: 920 });
    await page.locator(".section-nav button", { hasText: /^Zafiyetler$/ }).click();
    await page.getByText("CVE-2024-21762").first().waitFor();
    const nvdLink = page.locator('a[href="https://nvd.nist.gov/vuln/detail/CVE-2024-21762"]').first();
    await nvdLink.waitFor();
    assert.equal(await nvdLink.getAttribute("target"), "_blank");
    await page.locator("tbody tr", { hasText: "CVE-2024-21762" }).click();
    const cveDialog = page.locator("dialog.detail-dialog[open]");
    await cveDialog.waitFor();
    await cveDialog.getByText("Etkilenen FortiOS sürümleri").waitFor();
    await cveDialog.getByText("Önerilen işlem").waitFor();
    await cveDialog.locator(".dialog-head button").click();
    await cveDialog.waitFor({ state: "detached" });
    await page.locator(".section-nav button", { hasText: /^Bulgular$/ }).click();
    await page.locator('a.mitre-link[target="_blank"]').first().waitFor();
    await page.locator('a.tactic-link[target="_blank"]').first().waitFor();
    await page.locator(".section-nav button", { hasText: /^İleri analiz$/ }).click();
    await page.locator("button.ng-finding").first().click();
    await cveDialog.waitFor();
    await cveDialog.getByText("İlgili kurallar").waitFor();
    assert.ok((await cveDialog.locator(".rule-detail").count()) > 0);
    await cveDialog.locator(".dialog-head button").click();
    await cveDialog.waitFor({ state: "detached" });
    await button("Genel bakış", page.locator("aside")).click();
    const picker = page.locator("header select");
    await picker.selectOption({ label: "FirmwareFW" });
    await nav("Raporlar");
    await page.locator(".scope-summary strong", { hasText: "FirmwareFW" }).waitFor();
    assert.equal(await page.locator("tbody tr").count(), 1);
    await picker.selectOption("");
    await page.locator(".scope-summary strong", { hasText: "Tüm cihazlar" }).waitFor();
    await nav("Genel bakış");
    await page.locator(".stats button", { hasText: "CVE" }).click();
    {
      assert.ok((await page.locator("header select option").count()) > 2);
      await page.waitForURL(/devices.*metric=vulnerabilities/);
      await page.getByRole("button", { name: "FirmwareFW", exact: true }).click();
    }
    await page.waitForURL(/#\/analyses\/\d+\/vulnerabilities/);
    await page.getByRole("heading", { name: "Yazılım sürümü zafiyetleri" }).waitFor();
    await nav("Cihazlar");
    await page
      .locator("tbody tr", { hasText: "FirmwareFW" })
      .getByRole("button", { name: "Sil", exact: true })
      .click();
    await page.locator("dialog[open] button", { hasText: "Sil" }).click();
    await page.getByText("Cihaz silindi.").waitFor();
    await page.getByRole("button", { name: "FirmwareFW", exact: true }).waitFor({ state: "detached" });

    await button("İki adımlı doğrulama").click();
    await button("Kurulumu başlat").click();
    const secret = await page.getByLabel("Gizli anahtar", { exact: true }).inputValue();
    const currentCode = () =>
      execFileSync(python, ["-c", "from forticheck.portal.totp import code_for; print(code_for(input()))"], {
        input: secret,
        encoding: "utf8",
      }).trim();
    await page.fill('dialog input[name="code"]', currentCode());
    await button("Etkinleştir").click();
    await page.getByText("Kaydedildi", { exact: true }).waitFor();
    await page.locator("aside .profile button").click();
    await submitCredentials("tester");
    await loginCode.waitFor();
    assert.equal(await loginCode.evaluate((input) => input.required && input === document.activeElement), true);
    await submitCredentials("reader");
    await page.locator("aside .profile button").click();
    await submitCredentials("tester");
    await loginCode.fill(currentCode());
    await button("Oturum aç").click();
    await button("Kullanıcılar", page.locator("aside")).waitFor();
    assert.deepEqual(errors, []);
    console.log("Portal desktop, mobile, optional MFA, MITRE link and vulnerability checks passed");
  } catch (e) {
    if (page) console.error((await page.locator("body").innerText()).slice(0, 1300));
    throw e;
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
}
run().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
