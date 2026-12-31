# `crates/hive-bench/` — Release Benchmark & Audit Harness Contract

## Purpose
Owns the native Rust release benchmark and verification harness (`hive-bench`) validating `37/37` canonical thresholds (scaling, E2E HTTP, 5-arm ablation, privacy, Byzantine FL, immune, P1.1–P1.5 commercial audits, E1–E3/P2.1–P2.3 enterprise audits) plus Cortex head-to-head retrieval benchmarks.

## Ownership
- `crates/hive-bench/src/main.rs` — CLI runner, scale/E2E HTTP benchmarks, privacy/FL/immune audits, threshold gates, JSON evidence emitter.
- `crates/hive-bench/src/blind_corpus.rs` — Hash-verified 5-arm ablation loader (`blind_v1.1.1.json`, `holdout_v1.1.2.json`).
- `crates/hive-bench/src/commercial_bench.rs` — P1.1–P1.5 commercial audits (100k SQLite/FTS5 inspection, conflicts, provenance/revocation, matched-task ROI, cross-agent migration).
- `crates/hive-bench/src/enterprise_bench.rs` — E1–E3 and P2.1–P2.3 enterprise audits (RBAC/OIDC, multi-tenant isolation, tamper-evident audit chain, 1,000-node fleet, `k >= 5` analytics, marketplace, `/metrics`).
- Additional Cortex head-to-head benchmark modules (e.g., `turbo_bench.rs`) compare BM25-only, brute-force `f32` cosine, MapMe-style 5-signal blend, HIVE v2 baseline, Cortex Turbo (Rust), and Cortex Turbo + Blood.

## Local Contracts
- **Never fabricate numbers:** All emitted JSON evidence and README metrics must come from actual release-profile executions on pinned corpora (`benchmarks/MANIFEST.sha256`).
- **Canonical gates preserved:** All `37/37` canonical release thresholds must remain intact and pass before release.
- **Evidence validator compatibility:** Output JSON must pass `scripts/validate-evidence.py` and `scripts/verify-checkpoint.py`.
- **Cross-crate Blood FFI detection & CI diagnostics:** `p0_gate.rs` and `main.rs` must query `hive_core::is_blood_ffi_linked()` (never `cfg!(hive_blood_ffi)`). In `--json` mode, `run_p0_acceptance_gates` emits per-check `[PASS]`/`[FAIL]` diagnostics to `stderr` whenever `CI` is set or any gate fails so stdout stays pure JSON while CI logs stay actionable.
- **Authorship disclosure:** Synthetic corpora remain labeled as project-authored, never as third-party blind evaluations.

## Work Guidance
- Separate cold and warm timings and report hardware (`os/arch`, logical CPUs) accurately.
- Keep synthetic fixture secrets obviously non-real so secret scanners can distinguish test fixtures from leaked credentials.
- Save Cortex head-to-head output under `benchmarks/` without altering historical `benchmarks/evidence-v2.0.2.json` artifacts.

## Verification
```bash
cargo build --release -p hive-node -p hive-bench
cargo run --release -p hive-bench -- --scale-max 100000 --e2e-n 10000 --queries 200 --hived-bin ./target/release/hived --check-thresholds
python3 scripts/validate-evidence.py benchmarks/evidence-v2.0.2.json 2.0.2 --manifest benchmarks/MANIFEST.sha256 --min-e2e-n 100000 --expected-queries 200
python3 scripts/check-readme-reconciliation.py benchmarks/evidence-v2.0.2.json README.md
```

## Child DOX Index
- None.
- Parent retains: repository-wide invariants and release publication policy.
