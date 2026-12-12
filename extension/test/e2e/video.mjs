// Records a walkthrough video of the real extension talking to the real `cg` host.
//   cargo build --release && cd extension && npm run build && node test/e2e/video.mjs
// Same sandbox as run.mjs (fake gh, temp HOME/CG_HOME/profile). Needs ffmpeg.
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
const FRAMES = join(tmpdir(), "cg-video-" + process.pid); mkdirSync(FRAMES, { recursive: true });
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
const caps = []; // { file, kind: "popup"|"page", title, sub }
let n = 0;
const snap = async (pg, kind, title, sub) => { const file = join(FRAMES, `cap${n++}.png`); const h = kind === "popup" ? await pg.evaluate(() => Math.min(560, Math.ceil(document.querySelector("main, body > *:last-child")?.getBoundingClientRect().bottom ?? 560) + 12)) : null;
  await pg.screenshot({ path: file, ...(h ? { clip: { x: 0, y: 0, width: 360, height: Math.max(h, 300) } } : {}) }); caps.push({ file, kind, title, sub }); };
try {
  const popup = await browser.newPage();
  await popup.setViewport({ width: 360, height: 560, deviceScaleFactor: 2 });
  const openPopup = async () => {
    await popup.goto(`chrome-extension://${ID}/popup/popup.html`);
    await popup.waitForFunction(() => document.getElementById("status-pill").textContent !== "checking…", { timeout: 15000 });
  };
  await openPopup();
  await popup.waitForFunction(() => document.querySelectorAll("#chat-list li").length >= 3, { timeout: 15000 });
  await snap(popup, "popup", "1 · Verified identity", "The popup asks the local cg host. GitHub says Cyberhet, so profile Het and the ContextGuard workspace are active.");
  await popup.click('[data-tab="chats"]');
  await snap(popup, "popup", "2 · Only this profile's chats", "Chats are scoped to the active profile. Kirtan's private chat is not listed.");
  await popup.click("#chat-list .primary");
  await popup.waitForFunction(() => [...document.querySelectorAll(".chat-meta")].some((m) => m.textContent === "claude · ContextGuard / Firewall"), { timeout: 10000 });
  await snap(popup, "popup", "3 · Assign a chat to a project", "One click files the chat under ContextGuard / Firewall. The write goes through the firewall.");
  await popup.click('[data-tab="security"]');
  await snap(popup, "popup", "4 · Security checks", "Every check the firewall ran, live from the host.");

  const page = await browser.newPage();
  await page.setViewport({ width: 1100, height: 620, deviceScaleFactor: 2 });
  await page.setRequestInterception(true);
  page.on("request", (req) => {
    if (req.url().startsWith("https://claude.ai/")) {
      req.respond({ status: 200, contentType: "text/html", body: `<!doctype html><meta charset="utf-8"><title>Kirtan budget planning - Claude</title><body style="margin:0;font-family:system-ui;background:#f5f4ef"><div style="padding:150px 80px;color:#555"><h2 style="color:#333">Stand-in page at https://claude.ai/chat/…</h2><p>The real site is not loaded in this recording. The banner comes from the ContextGuard extension.</p></div>` });
    } else req.continue();
  });
  await page.goto("https://claude.ai/chat/kirtan-budget-1");
  await page.waitForSelector("#contextguard-banner", { timeout: 15000 });
  await new Promise((r) => setTimeout(r, 500));
  await snap(page, "page", "5 · Wrong context, blocked", "Het opens a chat that belongs to Kirtan. The extension puts up a warning before anything is typed.");

  login("kirtan-github"); // someone runs `gh auth switch`
  await popup.bringToFront();
  await openPopup();
  await new Promise((r) => setTimeout(r, 300));
  await snap(popup, "popup", "6 · Account switched mid-session", "GitHub now reports kirtan-github. The session is suspended and access is denied until Het confirms again.");
} finally {
  await browser.close();
}
const audit = readFileSync(join(env.CG_HOME, "audit.log"), "utf8");
assert.ok(audit.includes("context_mismatch"));

// Compose each capture into a 1920x1080 slide.
const b64 = (f) => "data:image/png;base64," + readFileSync(f).toString("base64");
const comp = await puppeteer.launch({ executablePath: CHROME, headless: "new", args: process.getuid?.() === 0 || process.env.CI ? ["--no-sandbox"] : [] });
const cp = await comp.newPage();
await cp.setViewport({ width: 1920, height: 1080 });
const FOOT = "Captured from the real extension and cg native host in headless Chrome · claude.ai replaced by a local stand-in page · gh simulated";
const slide = (inner) => `<!doctype html><body style="margin:0;width:1920px;height:1080px;background:radial-gradient(circle at 30% 20%,#1b2433,#0d1117 70%);font-family:Inter,system-ui,sans-serif;color:#e6edf3;display:flex;flex-direction:column">${inner}<div style="position:absolute;bottom:26px;width:100%;text-align:center;color:#7d8590;font-size:20px">${FOOT}</div></body>`;
const slides = [];
const shoot = async (html, secs) => { const f = join(FRAMES, `s${slides.length}.png`); await cp.setContent(html); await cp.screenshot({ path: f }); slides.push({ f, secs }); };
await shoot(slide(`<div style="margin:auto;text-align:center"><div style="font-size:30px;color:#39c5cf;letter-spacing:4px">CONTEXTGUARD</div><div style="font-size:76px;font-weight:700;margin:18px 0">Browser extension walkthrough</div><div style="font-size:32px;color:#9da7b3">Identity-aware context firewall for AI chats</div></div>`), 3);
for (const c of caps) {
  const img = c.kind === "popup"
    ? `<img src="${b64(c.file)}" style="width:470px;border-radius:18px;box-shadow:0 30px 80px #000a;border:1px solid #30363d">`
    : `<img src="${b64(c.file)}" style="width:1080px;border-radius:14px;box-shadow:0 30px 80px #000a;border:1px solid #30363d">`;
  await shoot(slide(`<div style="display:flex;align-items:center;gap:90px;margin:auto 110px;height:960px"><div style="flex:0 0 auto">${img}</div><div style="flex:1"><div style="font-size:54px;font-weight:700;line-height:1.15">${c.title}</div><div style="font-size:32px;color:#9da7b3;margin-top:28px;line-height:1.45">${c.sub}</div></div></div>`), 4.5);
}
await shoot(slide(`<div style="margin:auto;text-align:center"><div style="font-size:64px;font-weight:700">Local-first. Fails closed.</div><div style="font-size:32px;color:#9da7b3;margin-top:24px">Rust core · cg CLI · Git guard · Claude Code plugin · MV3 extension</div></div>`), 3);
await comp.close();

const list = slides.map((s) => `file '${s.f}'\nduration ${s.secs}`).join("\n") + `\nfile '${slides.at(-1).f}'\n`;
writeFileSync(join(FRAMES, "list.txt"), list);
const mp4 = join(SHOTS, "extension-demo.mp4"), gif = join(SHOTS, "extension-demo.gif");
const ff = (...a) => execFileSync("ffmpeg", ["-y", "-loglevel", "error", ...a]);
ff("-f", "concat", "-safe", "0", "-i", join(FRAMES, "list.txt"), "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-crf", "20", "-movflags", "+faststart", mp4);
ff("-i", mp4, "-vf", "fps=8,scale=1100:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=128[p];[b][p]paletteuse", gif);
copyFileSync(caps.at(-1).file, join(SHOTS, "popup-suspended.png"));
console.log("video:", mp4, gif);
