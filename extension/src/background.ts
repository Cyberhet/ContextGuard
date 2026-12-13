// Service worker: watches supported AI tabs, reports the conversation to the
// Rust host, and updates the badge and in-page banner from the host's verdict.

import { ask } from "./native.js";
import { badgeFor, Finding, isConversationUrl, platformFor, worst } from "./shared.js";

interface TabVerdict {
  url: string;
  chatId: string | null;
  findings: Finding[];
  authorized: boolean;
  error?: string;
}

async function evaluate(tabId: number, url: string, title: string): Promise<void> {
  const platform = platformFor(url);
  if (!platform) return;
  const status = await ask("status");
  let verdict: TabVerdict = { url, chatId: null, findings: [], authorized: status.ok && status.authorized === true };
  if (!status.ok) verdict.error = status.error;

  if (isConversationUrl(url)) {
    const r = await ask("observe_tab", { platform, url, title });
    if (r.ok) {
      verdict = { ...verdict, chatId: (r.chat_id as string) ?? null, findings: (r.findings as Finding[]) ?? [] };
    } else {
      verdict.error = r.error;
    }
  }
  await chrome.storage.session.set({ [`tab:${tabId}`]: verdict });

  const level = worst(verdict.findings);
  const badge = badgeFor(level, verdict.authorized);
  await chrome.action.setBadgeText({ tabId, text: badge.text });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });

  const shown = verdict.findings.filter((f) => f.level !== "info");
  try {
    await chrome.tabs.sendMessage(tabId, { kind: "contextguard:findings", findings: shown });
  } catch {
    // Content script not ready yet; the next update will deliver it.
  }
}

// One evaluation per (url, title) per tab: Chrome fires several update events per navigation.
const lastEvaluated = new Map<number, string>();

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (!tab.url || !platformFor(tab.url)) return;
  if (info.status !== "complete" && info.title === undefined && info.url === undefined) return;
  const key = `${tab.url}|${tab.title ?? ""}`;
  if (lastEvaluated.get(tabId) === key) return;
  lastEvaluated.set(tabId, key);
  evaluate(tabId, tab.url, tab.title ?? "").catch((e) => {
    // The tab may have closed mid-check; allow a retry on the next update.
    lastEvaluated.delete(tabId);
    console.warn("ContextGuard: tab check failed", e);
  });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  lastEvaluated.delete(tabId);
  void chrome.storage.session.remove(`tab:${tabId}`);
});

// The popup asks for a re-check after the user assigns a chat.
chrome.runtime.onMessage.addListener((msg, sender, sendResponse): boolean => {
  if (sender.id !== chrome.runtime.id) return false;
  if (msg?.kind !== "contextguard:recheck" || typeof msg.tabId !== "number") return false;
  chrome.tabs
    .get(msg.tabId)
    .then(async (tab) => {
      if (tab.url) await evaluate(msg.tabId, tab.url, tab.title ?? "");
    })
    .catch((e) => console.warn("ContextGuard: re-check failed", e))
    .finally(() => sendResponse(true));
  return true; // keep the channel open for the async response
});
