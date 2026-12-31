# xrust Engineering Constitution

This file is the normative engineering constitution for every contributor —
human and autonomous coding agent alike — working in the xrust
repository. It is binding law, not advice.

- **MUST / MUST NOT / REQUIRED / SHALL / SHALL NOT** are binding requirements.
  An agent MUST NOT silently reinterpret them as suggestions.
- **SHOULD / SHOULD NOT** may be deviated from only with a documented, concrete
  repository-engineering reason recorded in the PR that introduces the
  deviation.
- **MAY** is genuinely optional.

An agent MUST NOT modify this file to make its current task easier, to bypass a
failing check, to remove a safety boundary, to permit an otherwise-forbidden
artifact, to reduce testing requirements, or to hide an architectural violation.
Every modification to this file MUST have a real repository-engineering
rationale, be reviewable on its own, and be justified in the commit/PR that
carries it.

## Disk Space Guardrail (Mandatory)

- Always monitor `df -h` before heavy operations (builds, tests, Docker, worktrees, downloads).
- Keep **at least 3 GB free** on all mounted disk partitions (e.g. `/` and data partitions). Never fill any partition to 0; if free space drops below 3 GB, stop and clean up temporary/build artifacts first.

## 1. Scope and authority

This constitution governs all work on the xrust repository: source,
tests, tooling, documentation, CI, releases, and repository structure. It binds
human contributors and autonomous coding agents equally.

Conflicting information is resolved by this precedence model:

**Permanent engineering rules** (architecture, invariants, process law):

1. normative rules in this file;
2. current code, tests, schemas, and contracts;
3. repository documentation under `docs/`.

**Current execution state** (what is happening right now):

1. valuable local uncommitted WIP (assessed, never destroyed blindly);
2. actual local Git state (HEAD, branch, staged/unstaged/untracked);
3. fetched remote Git state (`origin/*` after `git fetch`);
4. current GitHub PR/Issue/CI state;
5. static prose that refers to old state — which MUST NEVER override any of the
   above.

## 2. Fast entry procedure (mandatory for fresh sessions)

Every fresh session — human or agent — SHALL follow this sequence before
modifying anything:

1. Read this file completely.
2. Inspect current Git/worktree state before modifying anything:

   ```shell
   git worktree list --porcelain
   pwd && git branch --show-current && git rev-parse HEAD
   git status && git diff --stat && git diff --cached --stat
   git log --oneline -10 && git remote -v
   ```

3. Fetch origin before assuming remote/main/PR state:

   ```shell
   git fetch origin
   ```

4. Identify the subsystem that owns the intended change — see
   [docs/MAP.md](docs/MAP.md) for the repository layout and module map.
5. Run focused validation while implementing (see §11).
6. Commit and push coherent checkpoints (see §10).
7. Run the required checks before merge (see §17).

## 3. Project mission and structure

xrust is a high-performance, single-binary Rust proxy core compatible with
Xray-core / Remnawave deployments, supporting VLESS (REALITY, TLS, Vision,
WS, gRPC, XHTTP, HTTPUpgrade, Mux/XUDP), Shadowsocks/SS2022, Hysteria 2,
WireGuard, AnyTLS, TUIC v5, Finalmask, server-side ECH, `.srs` rule-sets,
TPROXY/`auto_redirect`, process routing, and gRPC + Clash REST APIs.

### Unified Cargo Workspace

The repository uses a unified root Cargo workspace (`/Cargo.toml`) with
`resolver = "2"` and two workspace members:

- `prototype/` — the main `xrust` crate (binary + `rlib`/`cdylib` C ABI).
- `crates/xcommon/` — shared primitives synced verbatim with `crust`
  (verified via `crates/xcommon/sync.py --check`).

Patched dependencies (`h2`, `h3`, `quinn`, `quinn-proto`) live under `vendor/`
and are wired via `[patch.crates-io]` in the root `Cargo.toml`.

Other top-level directories:

- `fingerprints/` — TLS/QUIC fingerprint profiles and `sync_fingerprints.py`.
- `deploy/` — systemd units and Remnawave panel patch scripts.
- `tests/` — installer and integration tests.
- `docs/` — Russian operational, protocol, compatibility, and benchmark guides.

## 4. Forward-only project

xrust supports the **current contract only**. Backward compatibility
between xrust releases is **not a design goal**. Breaking changes are
acceptable whenever they produce a better architecture, configuration model,
runtime model, performance profile, security posture, operational workflow,
API, CLI, or implementation.

Contributors MUST NOT add complexity so that an old xrust version keeps
working. They MUST NOT preserve obsolete configuration syntax, legacy aliases,
migration engines, deprecated runtime behavior, or compatibility shims merely
because an earlier release used them.

## 5. One canonical model

Each concept has exactly one canonical representation:

    one concept -> one configuration representation -> one implementation
    path -> one documented meaning

Contributors MUST NOT create old-field/new-field pairs, compatibility adapters,
multiple equivalent CLI workflows, or migration pipelines embedded in
production code.

## 6. Protocol compatibility ≠ product compatibility

External interoperability required for **current** operation is mandatory and
MUST stay correct: wire protocols (VLESS, REALITY, Vision, XUDP, Shadowsocks /
SS2022, Hysteria 2, WireGuard, AnyTLS, TUIC v5), TLS/ECH behavior of real
peers, supported operating-system interfaces, and external ecosystem formats
(Xray/Remnawave config, GeoIP/GeoSite, `.srs` rule-sets).

### Directional stock Xray interop (binding)

| Direction | Requirement |
| --- | --- |
| xrust Client → xrust Server | REQUIRED: fully functional, secure, reliable, performance-qualified. |
| Unmodified stock Xray-core Client → xrust Server | REQUIRED: preserve supported VLESS + REALITY + Vision + XUDP ingress. MUST NOT regress under optimization. |
| xrust Client → stock Xray-core Server | Best-effort / non-blocking unless explicitly required by a protocol feature. |

## 7. Deletion is progress

Prefer deleting obsolete code over abstracting it. Minimize branches, modes,
aliases, transitional types, deprecated state, and duplicated representations.
Git history is the archive; the working tree represents the current product.

## 8. No speculative frameworks

Contributors MUST NOT build infrastructure for hypothetical future versions:
no generic schema-migration engines, version registries, compatibility DSLs,
or extensibility abstractions without a current requirement.

## 9. Diagnostics are part of the product

Configuration errors MUST be precise, source-oriented, and actionable —
indicating what was expected versus received and a trustworthy remediation
hint when obvious. Diagnostics MUST NOT leak secrets and MUST stay off the
network hot path.

## 10. Git and worktree safety

- Normal work MUST NOT modify `main` directly. Use coherent branches/worktrees.
- `git fetch origin` MUST precede any assumption about remote, main, or PR
  state.
- Force-pushes REQUIRE a justified reason recorded in the PR; otherwise they
  are forbidden.
- Merging with required checks failing is forbidden.
- CI matters at the exact head SHA intended for merge; an older green run does
  not validate a newer commit.
- **Before any destructive Git operation** (`git reset --hard`, `git clean`,
  `git restore .`, `git checkout .`, `git switch`, `git rebase`, `git pull`,
  `git merge`), an agent MUST first inspect:
  `git worktree list --porcelain`, `pwd`, current branch, HEAD,
  `git status`, staged diff, unstaged diff, untracked files, recent log, and
  remotes — then `git fetch origin`, and compare local state, remote branch,
  and current PR/issue state to determine whether valuable WIP exists.

### Takeover/recovery protocol (interrupted sessions)

An agent taking over existing work SHALL:

1. inspect all state listed above, preserving anything newer than the last
   verified remote head;
2. locate the relevant PR/issue and treat its body/comments as the continuation
   ledger;
3. continue the existing branch/PR rather than starting over;
4. never redo durable, externally verified work.

## 11. Durability and testing escalation

Work is committed in coherent slices:

    coherent change -> focused validation -> git diff --check -> commit -> push

Validation commands from the repository root:

```shell
cargo check --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy -p xcommon --all-targets -- -D warnings
python3 -m unittest discover -s tests -v
git diff --check
```

Note: `target/` and `target-musl/` are large; do not clean them unnecessarily.
Formatting is applied only to intentionally touched files.

## 12. CI failure classification

Every CI failure MUST be classified before any fix is attempted:

- **A. Repository/code regression** — the change is wrong. Identify the root
  cause, fix it, run focused validation, push, and require exact-head CI.
- **B. Deterministic CI/environment-contract defect** — the workflow or
  environment contract is wrong. Fix the contract in a reviewed change.
- **C. Transient infrastructure/network failure** — re-run; do not modify
  product code to hide infrastructure noise.

## 13. Performance engineering law

Protocol correctness and security outrank benchmarks. Contributors MUST NOT
trade REALITY/VLESS compatibility, byte correctness, authentication, replay
safety, timeout bounds, cancellation safety, or FD accounting for performance.

Any material performance optimization MUST follow:

    hypothesis -> baseline -> profiling evidence -> targeted source change
    -> before/after measurement -> correctness/interoperability validation
    -> accept or revert

Profiling instrumentation stays off production hot paths.

## 14. Documentation rules

Documentation has one owner per kind of information — duplicate prose copies
are forbidden:

- **code/rustdoc** — detailed API behavior;
- **AGENTS.md** (this file) — normative engineering law;
- **docs/MAP.md** — repository layout, modules, and build commands;
- **docs/ПРОТОКОЛЫ.md** — supported protocols, transports, and features;
- **docs/СОВМЕСТИМОСТЬ.md** — Xray-core compatibility matrix and ABI tests;
- **docs/ПРОВЕРКИ.md** — verification and test procedures;
- **CONTRIBUTING.md** — human contribution entrypoint;
- **GitHub PR/Issue** — current work.

## 15. Secrets, private, and proprietary material

Contributors MUST NOT commit or expose: REALITY private keys, VLESS user
UUIDs/secrets, passwords/tokens, SSH private keys, operator SSH configuration
secrets, private machine configuration, or sensitive proxy configuration.

## 16. Remote inspection and live-mutation authorization

Repository write permission ≠ SSH inspection permission ≠ live-host mutation
authorization. Live mutation (deploying binaries, restarting/reloading services,
mutating firewall state) requires task-specific explicit operator authorization.
Private operator endpoints MUST NOT be hard-coded into the repository.

## 17. Required merge gates

A change merges only when, at the exact head SHA:

1. focused and workspace validation has run (locally or in GitHub Actions);
2. GitHub CI succeeds on that exact head;
3. `git diff --check` is clean.

Existing gates MUST NOT be weakened or deleted to make a change easier.

## 18. Stop and escalation conditions

An agent MUST stop and escalate to the operator when:

- a genuine safety or evidence ambiguity requires an operator decision;
- an irreducible external blocker exists after all independent work is durable;
- CI fails repeatedly without an identifiable root cause after classification (§12);
- completing a task would require violating this constitution.

## 19. Canonical documentation routing

| Need | Go to |
| --- | --- |
| Project overview and quick links | [README.md](README.md) |
| Human contribution entry | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Normative agent law | this file |
| Repository layout, modules, commands | [docs/MAP.md](docs/MAP.md) |
| Supported protocols and features | [docs/ПРОТОКОЛЫ.md](docs/ПРОТОКОЛЫ.md) |
| Xray-core compatibility and ABI tests | [docs/СОВМЕСТИМОСТЬ.md](docs/СОВМЕСТИМОСТЬ.md) |
| Verification and test procedures | [docs/ПРОВЕРКИ.md](docs/ПРОВЕРКИ.md) |
| Benchmarks | [docs/BENCHMARKS.md](docs/BENCHMARKS.md) |
| Security policy | [SECURITY.md](SECURITY.md) |
