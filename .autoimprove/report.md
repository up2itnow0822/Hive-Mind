# Auto-Improve Report — recall_ndcg5_mrr_composite

Baseline → Final: 0.9312 → 0.9982 (max), 2 rounds, 1 accepted / 1 rejected.

| Round | Candidate | Score | Delta | Verdict | Notes |
|---|---|---|---|---|---|
| 1 | r1_subtoken_stem_embed | 0.9395 | +0.0083 | reject | Fixed tr_morph_retry & ho_sqlite_busy (0.5786->1.0), but failed cargo_test_ok and regressed ho_multihop_dns (delta +0.0083 < 0.015 band). |
| 2 | r2_subtoken_calibrated_causal_policy | 0.9982 | +0.0670 | accept | Sub-tokenizes camelCase/snake_case/kebab-case + light English stemming, calibrates cold-start sigmoid bias (-3.05) + kind_align (0.95), and boosts directed causal/refinement spreading activation (1.35x, damping 0.85). Held-out 0.9312->0.9982 (MRR=1.00 across all 27 tasks), cold-start FL gap 0.2776->0.4415, 15k HNSW p95=1.83ms, 29/29 tests pass, 0 leaks. |

Merge the run branch only with the user's go-ahead. Full per-round detail: rounds.jsonl; diffs: archive/.

<!-- qualitative sections below are preserved across regeneration -->
## Qualitative Analysis & Key Takeaways

### Why Round 1 Failed (and What It Taught Us)
- Adding sub-tokenization + prefix-6 hashing fixed morphological (`tr_morph_retry`) and `snake_case` (`ho_sqlite_busy`) recall immediately, **but** adding extra overlapping features pushed cold-start logits above `+2.5`, compressing the sigmoid output into `[0.92, 0.99]`. That broke the MemRL feedback unit test (`before=0.9247 -> after=0.9600`, insufficient headroom) and caused direct-symptom matches to overpower 1-hop causal fixes (`ho_multihop_dns`).

### Why Round 2 Cleared the Band by 4.5x (+0.0670)
- Dropping the noisy prefix-6 anchor while keeping clean `camelCase`/`snake_case`/`kebab-case` sub-tokenization + lightweight suffix stemming (`light_stem`) eliminated the lexical blind spots without inflating false overlap.
- Recalibrating the cold-start policy bias (`-2.35 -> -3.05`) restored full linear sigmoid dynamic range (`0.55–0.85`), increasing cold-start good-vs-noisy FL bid separation by **+59%** (`0.2776 -> 0.4415`).
- Raising `kind_align` (`0.40 -> 0.95`) and giving directed causal/refinement edges (`Causes`/`Refines`/`Shortcut`) a `1.35x` spreading-activation boost with `0.85` damping lifted primary-answer MRR to **1.0000** across all 27 train, held-out, and canary tasks while improving 15k-engram HNSW latency (`1.99ms -> 1.83ms` p95).

### Stop Condition & Next Phase
- Stopped cleanly at **metric ceiling** (`0.9982 / 1.0000`; remaining `0.0018` headroom is below the `0.015` noise band). Any future Phase 2 optimization should raise task difficulty to 10,000+ corpus distractors and multi-hop cross-node federated contradiction chains.
