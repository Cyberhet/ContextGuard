// Thin wrapper over Chrome Native Messaging. The extension never decides
// anything itself: it forwards requests to the Rust host and displays replies.

export const HOST = "com.contextguard.host";

export interface HostReply {
  ok: boolean;
  error?: string;
  denied?: boolean;
  [key: string]: unknown;
}

let nextId = 1;

export async function ask(type: string, fields: Record<string, unknown> = {}): Promise<HostReply> {
  const message = { type, id: nextId++, ...fields };
  try {
    const reply = (await chrome.runtime.sendNativeMessage(HOST, message)) as HostReply | undefined;
    if (!reply || typeof reply !== "object") return { ok: false, error: "empty reply from ContextGuard" };
    return reply;
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return {
      ok: false,
      error: `Cannot reach the ContextGuard host (${msg}). Run \`cg native install --extension-id ${chrome.runtime.id}\`.`,
    };
  }
}
