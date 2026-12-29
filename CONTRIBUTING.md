# Contributing to proxelo-proxy

**Direct pushes to `main` are forbidden.** Every change, including documentation
and releases, must go through a pull request.

**Enable auto-merge on every PR** once it is ready for review. All required
CI/CD checks must pass on the latest PR commit before merging. Never bypass
a failed, missing, skipped, or pending required check.

**All releases must go through [Release Please](.github/workflows/release-please.yml).**
Tag the merged release PR commit before publishing the matching `proxelo` tag.

## Start a change

Create a `feat/<name>`, `fix/<name>`, or `chore/<name>` branch from the
latest `main` in your fork or this repository. Make related commits on that
branch, then open one PR for the whole task. Do not open a separate PR for
each small change.

Use the [crate map](README.md#layout)
to find the component responsible for the behavior. For a bug, include a
minimal request or snapshot configuration and the expected and actual results.
Remove secrets and private traffic data before sharing a reproducer.

Follow the [development rules](README.md#development-rules):

- Keep `unsafe` code inside dedicated FFI crates. Document the safety
  requirements of any new calls across that boundary.
- Serving a request on a warm keepalive connection must remain allocation-free.
  For request processing changes, check the [allocation test](crates/server/tests/alloc.rs).
- For snapshot changes, explain whether existing configurations still load.
  Link related [API](https://github.com/null-variable/proxelo-api) and
  [control plane](https://github.com/null-variable/proxelo) PRs.

## Check your work

Use stable Rust with rustfmt and Clippy. Install the native dependencies in
[Build](README.md#build), then run these commands at the workspace root:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

For request processing changes, run `cargo test -p proxelo-server --test alloc`.
For performance claims, include the workload, build settings, and measurements
before and after the change.

## Submit the PR

Push your branch and open a PR targeting `main`. Use a
[Conventional Commit](https://www.conventionalcommits.org/) title such as
`fix: preserve the upstream timeout on retry`. Include the checks you ran
and explain any that require a different environment.

The [CI workflow](.github/workflows/ci.yml) combines workspace checks, fuzz
tests, and dependency policy checks in `validate`. After any new push, wait
for fresh results and address review feedback before merging.
