// Pure helpers shared by the service worker and popup. No chrome.* calls here,
// so they can be unit-tested in Node.

export type Platform = "claude" | "chatgpt";
export type Level = "info" | "warning" | "block";

export interface Finding {
  level: Level;
  message: string;
}

/** Map a tab URL to a supported platform, or null. Exact hosts only. */
export function platformFor(url: string | undefined): Platform | null {
  if (!url) return null;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== "https:") return null;
  if (u.hostname === "claude.ai") return "claude";
  if (u.hostname === "chatgpt.com") return "chatgpt";
  return null;
}

/** True when the URL is a specific conversation (not the home page). */
export function isConversationUrl(url: string): boolean {
  const p = platformFor(url);
  if (!p) return false;
  const segs = new URL(url).pathname.split("/").filter(Boolean);
  if (p === "claude") return segs.length === 2 && segs[0] === "chat";
  return (segs.length === 2 && segs[0] === "c") || (segs.length === 4 && segs[0] === "g" && segs[2] === "c");
}

/** Highest severity among findings. */
export function worst(findings: Finding[]): Level | null {
  const order: Level[] = ["info", "warning", "block"];
  let best = -1;
  for (const f of findings) best = Math.max(best, order.indexOf(f.level));
  return best < 0 ? null : order[best];
}

export function badgeFor(level: Level | null, authorized: boolean): { text: string; color: string } {
  if (level === "block") return { text: "!", color: "#c62828" };
  if (!authorized) return { text: "?", color: "#9e9e9e" };
  if (level === "warning") return { text: "!", color: "#f9a825" };
  return { text: "", color: "#2e7d32" };
}

/** Text the user may choose to paste into the chat. Never sent automatically. */
export const CHAT_WARNING = [
  "CONTEXTGUARD WARNING:",
  "",
  "A possible project or identity mismatch has been detected.",
  "Please stop using unrelated project instructions.",
  "Do not merge information from another profile or workspace.",
  "Ask the user to verify the active identity and workspace.",
  "ContextGuard requires authorization before accessing protected context.",
].join("\n");
