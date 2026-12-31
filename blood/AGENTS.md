# `blood/` — Native Blood Accelerator Contract

## Purpose
Owns the native Blood (`v0.0.26`) numerical and graph acceleration engine (`hive-blood-engine`) used by HIVE MIND Cortex for zero-copy C-ABI staticlib FFI (`libhive_blood_engine.a`) and fallback persistent `ndjson-v1` CLI/daemon execution covering vector quantization, ARMv8.2 SDOT `int8` cosine, BM25+ lexical scoring, hybrid reranking, and Barnes-Hut force-directed layout.

## Ownership
- `blood/hive-blood-engine/package.blood` — Blood package manifest (`entry: hive_blood_engine.main`, `toolchain: 0.0.26`, `ffi: Ffi { symbols: ["blood_*"] }`).
- `blood/hive-blood-engine/include/hive_blood.h` — Generated C-ABI header (`--rt-prefix hive_blood --emit-header include/hive_blood.h`; do not hand-edit).
- `blood/hive-blood-engine/src/ffi.blood` — Zero-copy `@export` C-ABI kernels (`blood_ffi_version`, `blood_hamming_topk`, `blood_cosine_i8_topk` with `std.simd.i8x16.sdot`, `blood_hybrid_rerank`, `blood_barnes_hut_step`) with strict `-1/-2/-3` validation and zero-allocation in-place top-k heaps.
- `blood/hive-blood-engine/src/quantize.blood` — 1-bit sign Hamming (popcount) and symmetric `int8` cosine/dot kernels.
- `blood/hive-blood-engine/src/bm25.blood` — BM25+ lexical scoring kernel with phrase boosting.
- `blood/hive-blood-engine/src/retrieval.blood` — Multi-signal hybrid reranking (vector, BM25+, RRF, pheromone, tier, recency, graph hop bonus) + `ScoringPolicy` effect service.
- `blood/hive-blood-engine/src/quadtree.blood` — Arena-backed Barnes-Hut quadtree spatial index (`theta` default `0.9`).
- `blood/hive-blood-engine/src/force.blood` — `d3-force`-compatible physics step solver (repulsion, springs, center, collide, pinned `fx`/`fy`).
- `blood/hive-blood-engine/src/main.blood` — CLI flags (`--version`, `--health`, `--bench`, `--daemon`) and persistent `ndjson-v1` stdin/stdout server.
- `blood/hive-blood-engine/src/engine_tests.blood` — Unit, `provide { ... }` effect-mocking, `std.Tape` property-based, and FFI validation tests.
- `scripts/install-blood.sh` — SHA-256-verified Blood `v0.0.26` installer supporting flat and nested tarballs with fail-closed staging.
- `scripts/test-install-blood.sh` — 4-case offline regression suite (flat, nested, corrupted SHA-256, missing binary).

## Local Contracts
- **Zero-Copy C-ABI Staticlib (`include/hive_blood.h`, `--rt-prefix hive_blood`):**
  - Exported functions: `blood_ffi_version() -> u32`, `blood_hamming_topk(...) -> i32`, `blood_cosine_i8_topk(...) -> i32`, `blood_hybrid_rerank(...) -> i32`, `blood_barnes_hut_step(...) -> i32`.
  - Non-trap negative error codes: `-1` (null pointer), `-2` (invalid dim / `top_k == 0` / non-finite param / `theta <= 0` / `iterations == 0`), `-3` (out-of-range link index or size overflow).
  - Foreign-thread lifecycle: callers wrap calls with `hive_blood_thread_enter()` / `hive_blood_thread_leave()` and verify `hive_blood_last_trap_code() == 0` immediately on the same thread.
- **Fallback Wire Protocol (`ndjson-v1`):** `--daemon` reads one JSON object per line from stdin and flushes one JSON object per line to stdout, echoing optional `id: u64`. Supported commands: `ping`, `batch_hamming`, `batch_cosine_i8`, `rerank`, `layout`, `stats`, `quit`. Malformed/unknown lines return `{"ok":false,"error":"..."}` and keep the daemon alive.
- **Zero-crash fallback:** `hived` treats both staticlib FFI and CLI daemon as optional accelerators; missing artifacts, non-zero trap codes, or protocol errors fall back deterministically to Rust in `crates/hive-core`.
- **Build outputs:** `blood/hive-blood-engine/target/libhive_blood_engine.a` and `blood/hive-blood-engine/target/hive-blood-engine` are gitignored via root `.gitignore` (`target/`). Do not commit binaries or compiler caches; commit generated `include/hive_blood.h`.
- **Branding:** Keep all headers, symbols, and outputs branded to HIVE MIND (`hive-blood-engine` / `hive_blood_*`).

## Work Guidance
- Use Blood `v0.0.26` syntax (`package.blood`, `needs { ... }`, `provide { ... }`, `@export`, `std.simd.i8x16.sdot`). Consult `blood guide` rather than guessing syntax.
- Keep C-ABI signatures synchronized with `docs/reverse-engineering/sota-phase-contracts.md` and `crates/hive-core/src/blood_bridge/ffi.rs`.
- Always regenerate `include/hive_blood.h` via `sh scripts/build-blood.sh --release` after modifying `@export` signatures in `src/ffi.blood`.

## Verification
```bash
sh scripts/build-blood.sh --test
sh scripts/build-blood.sh --release
```

## Child DOX Index
- None (single engine package `hive-blood-engine/`).
- Parent retains: repository-wide invariants, Rust bridge integration, and release policies.
