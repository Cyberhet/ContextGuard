// Popup UI: dashboard, chat organizer and security panel. All data comes from
// the Rust host; the popup only renders it and forwards user choices.

import { ask, HostReply } from "./native.js";
import { CHAT_WARNING, Finding, platformFor } from "./shared.js";

interface Chat {
  id: string;
  platform: string;
  title: string;
  classification: string;
  workspace: string | null;
  workspace_id: string | null;
  project: string | null;
  suggested_project: string | null;
  assigned: boolean;
}
interface Workspace {
  id: string;
  name: string;
  projects: { id: string; name: string }[];
}

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

function el(tag: string, cls?: string, text?: string): HTMLElement {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function showError(msg: string | undefined): void {
  const e = $("error");
  if (!msg) return e.classList.add("hidden");
  e.textContent = msg;
  e.classList.remove("hidden");
}

function setTab(name: string): void {
  document.querySelectorAll<HTMLButtonElement>(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll<HTMLElement>(".panel").forEach((p) => p.classList.toggle("hidden", p.id !== name));
}

async function activeTab(): Promise<chrome.tabs.Tab | undefined> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

let workspaces: Workspace[] = [];
let chats: Chat[] = [];

async function load(): Promise<void> {
  const tab = await activeTab();
  const status = await ask("status");
  if (!status.ok) {
    showError(status.error);
    setPill("unavailable", "bad");
    return;
  }
  showError(undefined);
  renderDashboard(status, tab);
  renderSecurity(status);

  const verdict = tab?.id !== undefined ? ((await chrome.storage.session.get(`tab:${tab.id}`))[`tab:${tab.id}`] as { chatId: string | null; findings: Finding[] } | undefined) : undefined;
  renderFindings(verdict?.findings ?? []);

  if (status.authorized) {
    const [w, c, ev] = await Promise.all([ask("list_workspaces"), ask("list_chats"), ask("recent_events")]);
    workspaces = (w.workspaces as Workspace[]) ?? [];
    chats = (c.chats as Chat[]) ?? [];
    renderEvents((ev.events as { ts: string; level: string; message: string }[]) ?? []);
    renderProjectFilter();
    renderChats();
    const current = chats.find((x) => x.id === verdict?.chatId);
    $("d-chat").textContent = current ? `${current.title} (${current.assigned ? current.workspace : "unassigned"})` : verdict?.chatId ? "not visible to this profile" : "–";
  }
}

function setPill(text: string, cls: "ok" | "bad" | "warn"): void {
  const p = $("status-pill");
  p.textContent = text;
  p.className = `pill ${cls}`;
}

function renderDashboard(s: HostReply, tab: chrome.tabs.Tab | undefined): void {
  const identity = s.identity as { status: string; github_login?: string; reason?: string };
  $("d-identity").textContent = identity.status === "verified" ? identity.github_login ?? "–" : "not verified";
  $("d-profile").textContent = (s.profile as string) ?? "–";
  $("d-workspace").textContent = (s.workspace as string) ?? "–";
  $("d-project").textContent = (s.project as string) ?? "–";
  $("d-platform").textContent = platformFor(tab?.url) ?? "not a supported AI site";
  if (s.authorized) setPill("protected", "ok");
  else setPill("no authorized session", "warn");
}

function renderFindings(findings: Finding[]): void {
  const box = $("findings");
  box.replaceChildren();
  for (const f of findings) box.appendChild(el("div", `finding ${f.level}`, f.message));
  if (findings.some((f) => f.level === "block")) setPill("conflict detected", "bad");
}

function renderEvents(events: { ts: string; level: string; message: string }[]): void {
  const ul = $("events");
  ul.replaceChildren();
  if (events.length === 0) ul.appendChild(el("li", "muted", "No events for this profile."));
  for (const e of events.slice(0, 8)) {
    const li = el("li");
    li.appendChild(el("span", `lvl-${e.level}`, e.level === "block" ? "BLOCK " : ""));
    li.appendChild(document.createTextNode(`${e.ts.slice(5, 16).replace("T", " ")}  ${e.message}`));
    ul.appendChild(li);
  }
}

function renderSecurity(s: HostReply): void {
  const identity = s.identity as { status: string; github_login?: string; reason?: string };
  const checks: [string, boolean, string][] = [
    ["Identity verified", identity.status === "verified", identity.status === "verified" ? `GitHub ${identity.github_login}` : identity.reason ?? ""],
    ["Session authorized", s.authorized === true, (s.reason as string) ?? `expires ${s.expires_at ?? "?"}`],
    ["Workspace ownership", s.authorized === true && s.workspace != null, (s.workspace as string) ?? "unknown"],
    ["Profile confirmed", s.verification === "local_confirmed", s.verification === "local_confirmed" ? "typed at session start" : "not confirmed"],
    ["Git policy configured", s.git_policy_configured === true, s.git_policy_configured ? "commits and pushes are checked" : "protected Git operations will be blocked"],
  ];
  const ul = $("checks");
  ul.replaceChildren();
  for (const [name, ok, detail] of checks) {
    const li = el("li");
    li.appendChild(el("span", `mark ${ok ? "ok" : "bad"}`, ok ? "✔" : "✖"));
    const body = el("div");
    body.appendChild(el("div", "", name));
    body.appendChild(el("div", "chat-meta", detail));
    li.appendChild(body);
    ul.appendChild(li);
  }
}

function renderProjectFilter(): void {
  const sel = $<HTMLSelectElement>("filter-project");
  const keep = sel.value;
  sel.replaceChildren(new Option("All projects", ""));
  for (const w of workspaces) for (const p of w.projects) sel.appendChild(new Option(`${w.name} / ${p.name}`, p.name));
  sel.value = keep;
}

function renderChats(): void {
  const ul = $("chat-list");
  ul.replaceChildren();
  const project = $<HTMLSelectElement>("filter-project").value;
  const onlyUnassigned = $<HTMLInputElement>("filter-unassigned").checked;
  const shown = chats.filter((c) => (!onlyUnassigned || !c.assigned) && (!project || c.project === project));
  if (shown.length === 0) ul.appendChild(el("li", "muted", "No conversations yet. Open a chat on claude.ai or chatgpt.com."));
  for (const c of shown) {
    const li = el("li");
    li.appendChild(el("div", "chat-title", c.title || "(untitled)"));
    const meta = c.assigned
      ? `${c.platform} · ${c.workspace}${c.project ? " / " + c.project : ""}`
      : `${c.platform} · unassigned${c.suggested_project ? ` · suggested: ${c.suggested_project}` : ""}`;
    li.appendChild(el("div", "chat-meta", meta));
    li.appendChild(assignControls(c));
    ul.appendChild(li);
  }
}

function assignControls(c: Chat): HTMLElement {
  const row = el("div", "chat-assign");
  const sel = document.createElement("select");
  sel.setAttribute("aria-label", "Workspace and project");
  for (const w of workspaces) {
    sel.appendChild(new Option(w.name, `${w.id}|`));
    for (const p of w.projects) {
      const opt = new Option(`${w.name} / ${p.name}`, `${w.id}|${p.id}`);
      if (c.suggested_project === p.name && !c.assigned) opt.selected = true;
      sel.appendChild(opt);
    }
  }
  const btn = el("button", "primary", c.assigned ? "Move" : "Assign") as HTMLButtonElement;
  btn.addEventListener("click", async () => {
    const [workspace_id, project_id] = sel.value.split("|");
    btn.disabled = true;
    const r = await ask("assign_chat", { chat_id: c.id, workspace_id, project_id: project_id || null });
    if (!r.ok) showError(r.error);
    const tab = await activeTab();
    if (tab?.id !== undefined) await chrome.runtime.sendMessage({ kind: "contextguard:recheck", tabId: tab.id });
    await load();
  });
  row.append(sel, btn);
  return row;
}

document.querySelectorAll<HTMLButtonElement>(".tab").forEach((b) => b.addEventListener("click", () => setTab(b.dataset.tab ?? "dashboard")));
$("filter-project").addEventListener("change", renderChats);
$("filter-unassigned").addEventListener("change", renderChats);
$("copy-warning").addEventListener("click", async () => {
  await navigator.clipboard.writeText(CHAT_WARNING);
  $("copy-warning").textContent = "Copied. Paste it into the chat yourself.";
});

void load();
