# Contributing to xrust

xrust is a forward-only project: changes should improve the current
contract rather than preserve obsolete product behavior. Read [AGENTS.md](AGENTS.md)
for the engineering invariants before making a change.

Use the [repository map](docs/MAP.md) to find the owning module and current
build and test commands. The root Cargo workspace and `cargo dev` tooling
were removed with the previous core.

## Development setup

Use the toolchain pinned by [`rust-toolchain.toml`](rust-toolchain.toml).
`prototype/` and `crates/xcommon/` are separate workspaces. From the repository
root, run both test suites:

```sh
cargo test --manifest-path prototype/Cargo.toml --locked --release
cargo test --manifest-path crates/xcommon/Cargo.toml
```

Before opening a pull request, check the relevant steps in the
[CI workflow](.github/workflows/rust.yml). The [compatibility guide](docs/СОВМЕСТИМОСТЬ.md#команды)
covers Go ABI tests and the stock Xray-core client → XRUST server loopback test.

Formatting and linting are strict. Check formatting before committing, avoid
unrelated formatting churn, and treat every Clippy warning as an error.

## Project policies

- Add a crate only for a real architectural boundary; prefer modules for
  ordinary source organization.
- Preserve exact benchmark identities and evidence; do not commit large raw
  captures or binaries.
- Keep fuzz targets aligned with parser and reconstruction attack surfaces.
- Put human documentation under `docs/`, apart from standard root entry files.
  Active plans and handoffs belong in GitHub issues and pull requests, not in
  the repository.

Pull requests should be narrowly scoped, explain semantic impact, identify the
tests and evidence run, and leave no required continuation state only on a local
machine. Report security vulnerabilities according to [SECURITY.md](SECURITY.md),
not in a public issue.
