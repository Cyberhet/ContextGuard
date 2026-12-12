# ContextGuard browser extension (Chromium, Manifest V3)

TypeScript compiled with `tsc`, no bundler, no runtime dependencies. About 30 KB built.

```bash
npm install
npm run build      # -> dist/
npm test           # build + unit tests (node:test)
CHROME_PATH=/usr/bin/google-chrome npm run e2e   # real Chrome + real `cg` native host
```

Load `extension/` as an unpacked extension, then run
`cg native install --extension-id pcddkglefpnaafjfaefcdonbalfebecf`.

Permissions: `nativeMessaging`, `storage` (session storage for per-tab verdicts), and host
access to `https://claude.ai/*` and `https://chatgpt.com/*` only (to read the tab URL/title
and show the banner). No `tabs`, no `<all_urls>`, no remote code.

The extension makes no security decisions. Everything it shows comes from the Rust host.

## Disclaimer

ContextGuard is an independent open-source project. It is not affiliated with, sponsored by, or
endorsed by Anthropic, OpenAI or GitHub. Claude, Claude Code, ChatGPT and GitHub are trademarks
of their respective owners and are named only to describe compatibility.
