Use a `feat/<name>`, `fix/<name>`, or `chore/<name>` branch. Group related commits into one PR. Do not open a separate PR for each small change.

## Change

<!-- Describe the affected traffic or snapshot behavior, including the before and after results. -->

Related issue or PR:

## How to verify

<!-- Include commands, test results, and a minimal request or configuration when useful. -->

## Runtime impact

<!-- Mention changes to allocations, latency, throughput, or snapshot compatibility. Include measurements for performance claims. -->

## Before merging

<!-- Mark inapplicable development items N/A. The CI/CD requirement always applies. -->

- [ ] I added or updated tests for changed behavior.
- [ ] I checked the warm connection allocation rule and kept any `unsafe` code inside dedicated FFI crates.
- [ ] All required CI/CD checks, including `validate`, passed on the latest PR commit.

Direct pushes to `main` are forbidden. Merge through this PR only.
