// End-to-end test: real Chrome + this extension + the real `cg` native host.
//
//   CHROME_PATH=/path/to/chrome npm run e2e
//
// Everything happens in a temp directory: a fake `gh` (so the GitHub identity
// can be switched), a temp CG_HOME, a temp HOME and a temp Chrome profile.
// Your real browser profile and ContextGuard data are not touched.
// claude.ai is NOT contacted: requests to it are answered locally with a
// stand-in page so the content script and service worker run for real.
import puppeteer from "puppeteer-core";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, copyFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const here = dirname(fileURLToPath(import.meta.url));
const EXT = resolve(here, "../..");
const REPO = resolve(EXT, "..");
const ID = "pcddkglefpnaafjfaefcdonbalfebecf"; // fixed by the "key" in manifest.json
const CHROME =
  process.env.CHROME_PATH ||
  (process.platform === "darwin" ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "/usr/bin/google-chrome");
const SHOTS = process.env.SCREENSHOT_DIR || join(REPO, "docs/images");
const cgBin = [join(REPO, "target/release/cg"), join(REPO, "target/debug/cg")].find(existsSync);
if (!cgBin) throw new Error("build cg first: cargo build");

const tmp = mkdtempSync(join(tmpdir(), "cg-e2e-"));
const bin = join(tmp, "bin");
mkdirSync(bin);
const ghScript = `#!/bin/sh\nif [ "$1" = api ] && [ "$2" = user ] && [ -s "$FAKE_GH_LOGIN_FILE" ]; then cat "$FAKE_GH_LOGIN_FILE"; exit 0; fi\nexit 4\n`;
writeFileSync(join(bin, "gh"), ghScript);
chmodSync(join(bin, "gh"), 0o755);
const env = {
  ...process.env,
  PATH: `${bin}:${dirname(cgBin)}:${process.env.PATH}`,
  HOME: tmp,
  CG_HOME: join(tmp, "cg-home"),
  FAKE_GH_LOGIN_FILE: join(tmp, "login"),
  NO_COLOR: "1",
};
const login = (who) => writeFileSync(env.FAKE_GH_LOGIN_FILE, who + "\n");
const cg = (...args) => execFileSync(cgBin, args, { env, encoding: "utf8" });
const ws = (n) => { const d = join(tmp, n); mkdirSync(d, { recursive: true }); return d; };

// Kirtan opens a private chat; later Het works in ContextGuard.
cg("init");
cg("profile", "add", "Het", "--github", "Cyberhet");
cg("profile", "add", "Kirtan", "--github", "kirtan-github");
login("kirtan-github");
cg("workspace", "add", "Personal", ws("kirtan"));
cg("session", "start", "--workspace", "Personal", "--confirm-profile", "Kirtan");
cg("chat", "register", "--platform", "claude", "--url", "https://claude.ai/chat/kirtan-budget-1", "--title", "Kirtan budget planning");
cg("session", "end");
login("Cyberhet");
cg("workspace", "add", "ContextGuard", ws("contextguard"));
cg("project", "add", "Firewall", "--workspace", "ContextGuard");
cg("project", "add", "Extension", "--workspace", "ContextGuard");
cg("workspace", "git", "ContextGuard", "--email", "het@example.com", "--remote", "github.com/Cyberhet/ContextGuard");
cg("session", "start", "--workspace", "ContextGuard", "--project", "Firewall", "--confirm-profile", "Het");
cg("chat", "register", "--platform", "claude", "--url", "https://claude.ai/chat/fw-design-1", "--title", "Firewall check ordering");
cg("chat", "register", "--platform", "chatgpt", "--url", "https://chatgpt.com/c/ext-ui-2", "--title", "Extension popup layout");
cg("chat", "register", "--platform", "claude", "--url", "https://claude.ai/chat/misc-3", "--title", "Weekend trip ideas");
cg("native", "install", "--extension-id", ID);

// Chrome looks for host manifests in <user-data-dir>/NativeMessagingHosts as well.
const profile = join(tmp, "chrome-profile");
mkdirSync(join(profile, "NativeMessagingHosts"), { recursive: true });
const hostDir = process.platform === "darwin" ? "Library/Application Support/Google/Chrome/NativeMessagingHosts" : ".config/google-chrome/NativeMessagingHosts";
copyFileSync(join(tmp, hostDir, "com.contextguard.host.json"), join(profile, "NativeMessagingHosts/com.contextguard.host.json"));

const browser = await puppeteer.launch({
  executablePath: CHROME,
  headless: "new",
  // Google Chrome (unlike Chromium) ignores --load-extension, so load over CDP, which needs a pipe.
  pipe: true,
  enableExtensions: [EXT],
  args: [`--user-data-dir=${profile}`, ...(process.getuid?.() === 0 || process.env.CI ? ["--no-sandbox"] : [])],
  env,
});
try {
  // 1. Popup shows identity and profile from the native host.
  const popup = await browser.newPage();
  await popup.setViewport({ width: 360, height: 560, deviceScaleFactor: 2 });
  await popup.goto(`chrome-extension://${ID}/popup/popup.html`);
  await popup.waitForFunction(() => document.getElementById("status-pill").textContent !== "checking…", { timeout: 15000 });
  await popup.waitForFunction(() => document.querySelectorAll("#chat-list li").length >= 3, { timeout: 15000 });
  const text = (id) => popup.$eval(`#${id}`, (e) => e.textContent);
  assert.equal(await text("d-identity"), "Cyberhet");
  assert.equal(await text("d-profile"), "Het");
  assert.equal(await text("d-workspace"), "ContextGuard");
  const chats = await popup.$eval("#chat-list", (e) => e.innerText);
  assert.ok(chats.includes("Firewall check ordering"));
  assert.ok(!chats.includes("Kirtan budget"), "another profile's chat must not be listed");
  await popup.screenshot({ path: join(SHOTS, "popup-dashboard.png") });
  await popup.click('[data-tab="chats"]');
  await popup.screenshot({ path: join(SHOTS, "popup-chats.png") });

  // 2. Assigning a chat goes through the host and the firewall.
  await popup.click("#chat-list .primary");
  await popup.waitForFunction(() => [...document.querySelectorAll(".chat-meta")].some((m) => m.textContent === "claude · ContextGuard / Firewall"), { timeout: 10000 });
  const state = JSON.parse(readFileSync(join(env.CG_HOME, "state.json"), "utf8"));
  assert.equal(state.chats.find((c) => c.title === "Firewall check ordering").classification, "confirmed");
  await popup.click('[data-tab="security"]');
  await popup.screenshot({ path: join(SHOTS, "popup-security.png") });

  // 3. Opening Kirtan's conversation while Het is active shows a blocking banner.
  const page = await browser.newPage();
  await page.setViewport({ width: 1100, height: 420, deviceScaleFactor: 2 });
  await page.setRequestInterception(true);
  page.on("request", (req) => {
    if (req.url().startsWith("https://claude.ai/")) {
      req.respond({ status: 200, contentType: "text/html", body: `<!doctype html><meta charset="utf-8"><title>Kirtan budget planning - Claude</title><body style="margin:0;font-family:system-ui;background:#f5f4ef"><div style="padding:130px 80px;color:#555"><h2 style="color:#333">Stand-in page at https://claude.ai/chat/…</h2><p>The real site is not loaded in this test. The banner comes from the ContextGuard extension.</p></div>` });
    } else req.continue();
  });
  await page.goto("https://claude.ai/chat/kirtan-budget-1");
  await page.waitForSelector("#contextguard-banner", { timeout: 15000 });
  await new Promise((r) => setTimeout(r, 400));
  await page.screenshot({ path: join(SHOTS, "banner-conflict.png") });
  const audit = readFileSync(join(env.CG_HOME, "audit.log"), "utf8");
  assert.ok(audit.includes("context_mismatch"), "conflict is recorded in the audit log");
  console.log("e2e: all checks passed; screenshots in", SHOTS);
} finally {
  await browser.close();
}
