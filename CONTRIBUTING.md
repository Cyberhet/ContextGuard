# Contributing

Thanks for helping. A few rules keep this project trustworthy:

1. **All security decisions live in `core/src/firewall.rs`** (or `git_guard.rs` for Git
   facts). Front ends (CLI, native host, hooks, extension) must not add their own allow/deny
   logic.
2. **Fail closed.** When something is unknown or ambiguous, deny and explain why.
3. **Tests check effects.** A security test should prove that data was not returned, a file
   was not written or a commit was not created, not just that an error message appeared.
4. **Don't weaken a check to make a test pass.**
5. **Keep dependencies minimal.** Open an issue before adding one.
6. **Be honest in docs.** Don't document a feature as working until it has been tested.

## Development

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cd extension && npm install && npm test
```

Integration tests run the real `cg` with a fake `gh` (see `apps/cli/tests/common/mod.rs`),
so you don't need a GitHub login to run them.

## Pull requests

Small, focused PRs with a clear description of the behaviour change and the tests that cover
it. Update `CHANGELOG.md` under "Unreleased".
