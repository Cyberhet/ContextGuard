// Renders demo/demo.sh into a terminal video (MP4 + GIF) and a still PNG.
//   cargo build --release && cd extension && npm install && cd .. && node demo/render.mjs
// Needs: Chrome (CHROME_PATH), ffmpeg, puppeteer-core (from extension/node_modules).
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(here, "..");
const require = createRequire(join(REPO, "extension/package.json"));
const puppeteer = require("puppeteer-core");
const OUT = process.env.OUT_DIR || join(REPO, "docs/images");
const DEMO_DIR = process.env.DEMO_DIR || (process.platform === "linux" ? "/home/het" : join(tmpdir(), "het"));

rmSync(DEMO_DIR, { recursive: true, force: true });
const SCRIPT = process.env.DEMO_SCRIPT || "demo.sh";
const NAME = process.env.OUT_NAME || "demo";
const TITLE = process.env.DEMO_TITLE || "ContextGuard — wrong GitHub account, push blocked";
const CAPTION = process.env.DEMO_CAPTION || `Recorded with demo/${SCRIPT} · GitHub CLI simulated for the recording`;
const raw = execFileSync("sh", [join(here, SCRIPT)], {
  env: { ...process.env, CLICOLOR_FORCE: "1", DEMO_DIR, DEMO_PAUSE: "0" },
  encoding: "utf8",
});
rmSync(DEMO_DIR, { recursive: true, force: true });

// Split into steps at the prompt marker printed by demo.sh.
const PROMPT = "\n\x1b[1;36m$\x1b[0m \x1b[1m";
const steps = raw.split(PROMPT).slice(1).map((chunk) => {
  const end = chunk.indexOf("\x1b[0m\n");
  return { cmd: chunk.slice(0, end), out: chunk.slice(end + 5).replace(/\n+$/, "") };
});

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const COLORS = { "1": "font-weight:700", "2": "color:#7d8590", "31": "color:#ff6b6b", "32": "color:#3fb950", "33": "color:#d29922", "36": "color:#39c5cf" };
function ansi(s) {
  let html = "", open = 0;
  for (const part of s.split(/(\x1b\[[0-9;]*m)/)) {
    const m = part.match(/^\x1b\[([0-9;]*)m$/);
    if (!m) { html += esc(part); continue; }
    if (m[1] === "0" || m[1] === "") { html += "</span>".repeat(open); open = 0; continue; }
    html += `<span style="${m[1].split(";").map((c) => COLORS[c] || "").join(";")}">`; open++;
  }
  return html + "</span>".repeat(open);
}

const page_html = (body) => `<!doctype html><html><head><style>
  body{margin:0;background:#0b0f17;display:flex;align-items:center;justify-content:center;height:100vh;font-family:Inter,system-ui,sans-serif}
  .win{width:1180px;height:640px;background:#0d1117;border:1px solid #30363d;border-radius:12px;box-shadow:0 20px 60px rgba(0,0,0,.5);overflow:hidden;display:flex;flex-direction:column}
  .bar{height:36px;display:flex;align-items:center;gap:8px;padding:0 14px;background:#161b22;border-bottom:1px solid #30363d;color:#8b949e;font-size:13px}
  .dot{width:12px;height:12px;border-radius:50%}
  .term{flex:1;padding:14px 18px;font:15px/1.5 "DejaVu Sans Mono",Menlo,monospace;color:#e6edf3;white-space:pre-wrap;word-break:break-word;overflow:hidden;display:flex;flex-direction:column;justify-content:flex-end}
  .p{color:#39c5cf;font-weight:700} .c{font-weight:700} .cur{background:#e6edf3;color:#0d1117}
  .cap{position:absolute;bottom:14px;width:100%;text-align:center;color:#7d8590;font-size:13px}
</style></head><body><div class="win"><div class="bar"><span class="dot" style="background:#ff5f57"></span><span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840"></span><span style="margin-left:10px">${esc(TITLE)}</span></div><div class="term"><div class="inner">${body}</div></div></div><div class="cap">${esc(CAPTION)}</div></body></html>`;

const frames = [];
let history = "";
const cursor = '<span class="cur"> </span>';
for (const { cmd, out } of steps) {
  for (let i = 0; i <= cmd.length; i += 3) frames.push(history + `<span class="p">$</span> <span class="c">${esc(cmd.slice(0, i))}</span>${cursor}`);
  for (let k = 0; k < 4; k++) frames.push(history + `<span class="p">$</span> <span class="c">${esc(cmd)}</span>${cursor}`);
  history += `<span class="p">$</span> <span class="c">${esc(cmd)}</span>\n${out ? ansi(out) + "\n" : ""}\n`;
  const big = /deny|MISMATCH|blocked/.test(out);
  const hold = big ? 70 : cmd.includes("switch") ? 22 : 14;
  for (let k = 0; k < hold; k++) frames.push(history + `<span class="p">$</span> ${cursor}`);
}

const tmp = mkdtempSync(join(tmpdir(), "cg-render-"));
const browser = await puppeteer.launch({
  executablePath: process.env.CHROME_PATH || (process.platform === "darwin" ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "/usr/bin/google-chrome"),
  headless: "new",
  args: process.getuid?.() === 0 ? ["--no-sandbox"] : [],
});
const page = await browser.newPage();
await page.setViewport({ width: 1280, height: 720, deviceScaleFactor: 1.5 });
await page.setContent(page_html(""));
for (let i = 0; i < frames.length; i++) {
  await page.evaluate((h) => (document.querySelector(".inner").innerHTML = h), frames[i]);
  await page.screenshot({ path: join(tmp, `f${String(i).padStart(5, "0")}.png`) });
}
await browser.close();

const fps = "15";
execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-framerate", fps, "-i", join(tmp, "f%05d.png"), "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "20", "-vf", "scale=1920:1080", join(OUT, `${NAME}.mp4`)]);
execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-framerate", fps, "-i", join(tmp, "f%05d.png"), "-vf", "scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96[p];[b][p]paletteuse=dither=none", join(OUT, `${NAME}.gif`)]);
execFileSync("cp", [join(tmp, `f${String(frames.length - 1).padStart(5, "0")}.png`), join(OUT, process.env.STILL_NAME || `${NAME}-final.png`)]);
rmSync(tmp, { recursive: true, force: true });
console.log(`rendered ${frames.length} frames to ${OUT}`);
