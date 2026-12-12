# Contributing to HIVE MIND

Thank you for your interest in contributing to **HIVE MIND**!

## Development Setup

### Prerequisites
- **Rust** `1.89+` (`rustup`, `cargo`)
- **Node.js** `22+` and **pnpm** `10+`
- **Git** `2.42+` (this repository uses Git's **SHA-256** object format)

### Clone & Build

```bash
git clone https://github.com/up2itnow0822/Hive-Mind.git
cd Hive-Mind
pnpm install --frozen-lockfile
cargo build --workspace
pnpm -r build
```

## Non-Negotiable Repository Invariants

1. **SHA-256 Git Workflows:** Never introduce `actions/checkout@v4` in GitHub Actions workflows — it initializes SHA-1 and fails on SHA-256 commits. Follow the native `git init --object-format=sha256` pattern in `.github/workflows/ci.yml`.
2. **Defensive-Only Security:** Contributions to the Digital Immune System must remain strictly defensive (detection, quarantine, dry-run verification, defensive patching, and privacy-scrubbed STIX/OSV/TAXII/MISP reporting).
3. **Privacy-by-Default:** Keep `PrivacyTier::LocalOnly` as the default, never transmit raw per-memory embeddings over federation routes, and keep external foraged claims quarantined behind the Guard-Bee gate.

## Required Local Checks Before Opening a PR

```bash
cargo test --workspace
cargo build --workspace
pnpm install --frozen-lockfile
pnpm -r build
pnpm -r test
cargo run --release -p hive-bench
pnpm hive demo
```

## Pull Request Process

- Branch off `main` using a descriptive branch name (`feat/...`, `fix/...`, `docs/...`, `perf/...`).
- Keep PRs focused and include regression tests for bug fixes or new security boundaries.
- `main` requires a PR, passing `CI / build` checks, and all review threads resolved (merge commits or rebase; no squash or force-push).
- Please adhere to our [Code of Conduct](./CODE_OF_CONDUCT.md).
