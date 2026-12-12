// In-page banner on supported AI sites. Display only: it never reads the
// conversation, never types into the chat and never submits anything.
// (Classic script: no imports.)

interface CgFinding {
  level: "info" | "warning" | "block";
  message: string;
}

const BANNER_ID = "contextguard-banner";
const WARNING_TEXT = [
  "CONTEXTGUARD WARNING:",
  "",
  "A possible project or identity mismatch has been detected.",
  "Please stop using unrelated project instructions.",
  "Do not merge information from another profile or workspace.",
  "Ask the user to verify the active identity and workspace.",
  "ContextGuard requires authorization before accessing protected context.",
].join("\n");

function render(findings: CgFinding[]): void {
  document.getElementById(BANNER_ID)?.remove();
  if (findings.length === 0) return;
  const block = findings.some((f) => f.level === "block");
  const host = document.createElement("div");
  host.id = BANNER_ID;
  // Shadow DOM keeps page styles out and our styles in.
  const root = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    .bar { position: fixed; top: 12px; left: 50%; transform: translateX(-50%); z-index: 2147483647;
      max-width: 560px; font: 13px/1.45 -apple-system, system-ui, sans-serif; color: #1a1a1a;
      background: #fff; border: 1px solid ${block ? "#e53935" : "#f9a825"}; border-left-width: 4px;
      border-radius: 8px; box-shadow: 0 4px 16px rgba(0,0,0,.12); padding: 10px 14px; }
    .title { font-weight: 600; color: ${block ? "#c62828" : "#8d6e00"}; margin-bottom: 4px; }
    .row { display: flex; gap: 8px; margin-top: 8px; }
    button { font: inherit; border: 1px solid #d0d0d0; background: #fafafa; border-radius: 6px; padding: 3px 10px; cursor: pointer; }
    button:hover { background: #f0f0f0; }`;
  const bar = document.createElement("div");
  bar.className = "bar";
  bar.setAttribute("role", "alert");
  const title = document.createElement("div");
  title.className = "title";
  title.textContent = block ? "ContextGuard security alert" : "ContextGuard warning";
  bar.appendChild(title);
  for (const f of findings) {
    const p = document.createElement("div");
    p.textContent = f.message; // textContent: host text is never parsed as HTML
    bar.appendChild(p);
  }
  const row = document.createElement("div");
  row.className = "row";
  const copy = document.createElement("button");
  copy.textContent = "Copy warning for the AI";
  copy.title = "Copies a warning you can paste into the chat yourself. Nothing is sent automatically.";
  copy.addEventListener("click", () => {
    void navigator.clipboard.writeText(WARNING_TEXT).then(() => (copy.textContent = "Copied"));
  });
  const close = document.createElement("button");
  close.textContent = "Dismiss";
  close.addEventListener("click", () => host.remove());
  row.append(copy, close);
  bar.appendChild(row);
  root.append(style, bar);
  document.documentElement.appendChild(host);
}

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (sender.id !== chrome.runtime.id) return;
  if (msg?.kind === "contextguard:findings" && Array.isArray(msg.findings)) {
    render(msg.findings as CgFinding[]);
  }
});
