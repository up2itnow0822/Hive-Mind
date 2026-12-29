# `blood/` — Native Blood Accelerator Contract

## Purpose
Owns the native Blood (`v0.0.26`) numerical and graph acceleration engine (`hive-blood-engine`) used by HIVE MIND Cortex for low-latency vector quantization, BM25+ lexical scoring, hybrid reranking, and Barnes-Hut force-directed layout.

## Ownership
- `blood/hive-blood-engine/package.blood` — Blood package manifest (`entry: hive_blood_engine.main`, `toolchain: 0.0.26`).
- `blood/hive-blood-engine/src/quantize.blood` — 1-bit sign Hamming (popcount) and symmetric `int8` cosine/dot kernels.
- `blood/hive-blood-engine/src/bm25.blood` — BM25+ lexical scoring kernel with phrase boosting.
- `blood/hive-blood-engine/src/retrieval.blood` — Multi-signal hybrid reranking (vector, BM25+, RRF, pheromone, tier, recency, graph hop bonus).
- `blood/hive-blood-engine/src/quadtree.blood` — Barnes-Hut quadtree spatial index (`theta` default `0.9`).
- `blood/hive-blood-engine/src/force.blood` — `d3-force`-compatible physics step solver (repulsion, springs, center, collide, pinned `fx`/`fy`).
- `blood/hive-blood-engine/src/main.blood` — CLI flags (`--version`, `--health`, `--bench`, `--daemon`) and persistent `ndjson-v1` stdin/stdout server.
- `blood/hive-blood-engine/src/engine_tests.blood` — Unit, `provide { ... }` effect-mocking, and `std.Tape` property-based tests.

## Local Contracts
- **Wire protocol (`ndjson-v1`):** `--daemon` reads one JSON object per line from stdin and flushes one JSON object per line to stdout, echoing optional `id: u64`. Supported commands: `ping`, `batch_hamming`, `batch_cosine_i8`, `rerank`, `layout`, `stats`, `quit`.
- **Fail-safe error handling:** Malformed or unknown lines return `{"ok":false,"error":"..."}` and keep the daemon alive.
- **Zero-crash fallback:** `hived` treats the Blood binary as an optional accelerator; missing binaries, failed `--health`, timeouts, or protocol errors fall back automatically to deterministic Rust implementations in `crates/hive-core`.
- **Build output:** Compile release binary to `blood/hive-blood-engine/target/hive-blood-engine` (gitignored via root `.gitignore`). Do not commit binaries or compiler caches.
- **Branding:** Keep engine output branded to HIVE MIND (`hive-blood-engine`).

## Work Guidance
- Use Blood `v0.0.26` syntax (`package.blood`, `needs { ... }`, `provide { ... }`). Consult the Blood toolchain (`blood guide`) rather than guessing syntax.
- Keep `ndjson-v1` request/response fields synchronized with `docs/reverse-engineering/integration-architecture.md` and `crates/hive-core/src/blood_bridge.rs`.
- Preserve `std.sys.Stdio` unbuffered flush semantics per response line in `--daemon` mode.

## Verification
```bash
cd blood/hive-blood-engine
blood check
blood lint
blood test
blood test --release
blood build --release --opt 3 -o target/hive-blood-engine
./target/hive-blood-engine --version
./target/hive-blood-engine --health
./target/hive-blood-engine --bench
```

## Child DOX Index
- None (single engine package `hive-blood-engine/`).
- Parent retains: repository-wide invariants, Rust bridge integration, and release policies.
