# Security policy

ContextGuard is a security tool, so reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability") on this repository. Include steps to reproduce,
the affected version (`cg version`) and your OS.

You can expect an acknowledgement within 7 days. Fixes for confirmed issues are released as
soon as practical and credited in the changelog unless you prefer otherwise.

## Scope

In scope: bypasses of the firewall or Git guard through ContextGuard's own interfaces (CLI,
hooks, native messaging, Claude Code hook), cross-profile data exposure, path traversal,
credential leakage in output or logs, native messaging input handling.

Out of scope: attacks that require control of the same OS account (see
[docs/threat-model.md](docs/threat-model.md)), skipping hooks with `--no-verify`, and the
behaviour of AI models or AI providers.

## Status

ContextGuard has not had an independent security audit. Do not treat it as production-ready
security infrastructure.
