import { test } from "node:test";
import assert from "node:assert/strict";
import { platformFor, isConversationUrl, worst, badgeFor } from "../dist/shared.js";

test("platform detection uses exact https hosts", () => {
  assert.equal(platformFor("https://claude.ai/chat/abc"), "claude");
  assert.equal(platformFor("https://chatgpt.com/c/abc"), "chatgpt");
  assert.equal(platformFor("http://claude.ai/chat/abc"), null);
  assert.equal(platformFor("https://claude.ai.evil.com/chat/abc"), null);
  assert.equal(platformFor("https://evil.com/?u=https://claude.ai"), null);
  assert.equal(platformFor("not a url"), null);
  assert.equal(platformFor(undefined), null);
});

test("conversation URLs", () => {
  assert.ok(isConversationUrl("https://claude.ai/chat/0f3c-11"));
  assert.ok(isConversationUrl("https://chatgpt.com/c/abc"));
  assert.ok(isConversationUrl("https://chatgpt.com/g/g-xyz/c/abc"));
  assert.ok(!isConversationUrl("https://claude.ai/new"));
  assert.ok(!isConversationUrl("https://chatgpt.com/"));
});

test("severity and badge", () => {
  assert.equal(worst([]), null);
  assert.equal(worst([{ level: "info", message: "" }, { level: "block", message: "" }]), "block");
  assert.equal(badgeFor("block", true).text, "!");
  assert.equal(badgeFor(null, false).text, "?");
  assert.equal(badgeFor(null, true).text, "");
});
