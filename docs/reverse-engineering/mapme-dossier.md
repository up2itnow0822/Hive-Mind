# Reverse-Engineering Dossier: MapMe

> **Purpose:** Evidence-backed reverse-engineering dossier of `up2itnow0822/MapMe` (compiled runtime artifacts at `~/MapMe/dist` and `~/MapMe/web`, corroborated with source at `targets/MapMe`) to inform clean-room Rust + Blood + Canvas implementation inside **HIVE MIND Cortex** (`feat/hive-cortex-rust-blood`).
>
> **Branding Rule:** All insights extracted here are architectural patterns and mathematical contracts only. Zero `MapMe` or `mapme-*` identifiers may appear in user-facing HIVE MIND routes, UI labels, CSS classes, MCP tools, or exported vault files.

---

## 1. REA Evidence Ledger

All static JavaScript application analyses were executed using REA CLI `7.2.0` (`analyze-javascript-application --detail complete --json`) under Node.js `v24.24.0`. Raw Evidence JSONs are retained outside Git under `/Users/billwilson/projects/hive-cortex-work/rea-evidence/`; the compact manifest is committed at [`rea-evidence-summary.json`](rea-evidence-summary.json).

| Target | REA Evidence ID | Root Artifact SHA-256 | Inventory Graph SHA-256 | Files Parsed | AST Nodes | Graph Nodes / Edges | Semantic Graph Nodes | Integrity Contradictions |
|---|---|---|---|---:|---:|---|---:|---:|
| `~/MapMe/dist` (backend, CLI, MCP, index, vault, serendipity) | `ev_1e10017d2cf0a277853d490fc66caecc1d216d4d9e44ba437f06895f4e5e6cc6` | `cc13399805f894d0ba527491a7042f332767b4377fd1b5ca111a6080dc0150bc` | `565d6c3b75a29bd9f970e9a9cd5eadef39a58710ec8544941dc0c2ea3493639a` | 130 / 133 | 158,387 | 1,262 nodes (1,123 `javascript-module`, 130 `javascript-asset`, 5 `endpoint`, 4 `artifact`) / 2,766 edges (`imports`: 1,896, `exposes`: 602, `contains`: 263, `calls`: 5) | 100,000 (truncated at REA ceiling) | 0 |
| `~/MapMe/web` (Next.js App Router UI & API routes) | `ev_45bfb2a02ed915c95554f3bd0fe0cdb63682e1bb65239cb70d7d8272ecbbf971` | `614a59a80ee4eb5517edc4f87b4c25bc42d020869d886bc3f7b0e0748141163e` | `f0f80584b10c29b15d112f68732e1ec7834f8433a842c6e347fce95db527e758` | 61 / 63 | 29,027 | 652 nodes (558 `javascript-module`, 61 `javascript-asset`, 29 `endpoint`, 3 `artifact`, 1 `package`) / 763 edges (`imports`: 479, `exposes`: 129, `contains`: 125, `calls`: 30) | 14,712 (complete) | 0 |

### Epistemic Classification (Observed vs. Derived vs. Inferred vs. Unknowns)

- **Observed (Shipped Artifact + Source):**
  - Compiled CommonJS/ESM module boundaries, 7 Next.js App Router pages recovered in REA route inventory `jsri:66dec7a764598e5785531903a573a7b035ce30176840f03b3b86a7f16544edba` (`/`, `/demo`, `/inbox`, `/map`, `/onboarding`, `/play`, `/settings/serendipity`), 17 Next.js API route handlers under `web/app/api/**`, and exact TypeScript algorithms in `targets/MapMe/src/**`.
- **Derived:**
  - REA static import/exposure graphs (`agm_1a9637c9...`, `agm_17536d9d...`) and the exact mathematical equivalence between `Bm25Index` and `PostingsBm25` and between `MemoryIndex` contributions and final score.
- **Inferred:**
  - REA marks candidate dynamic endpoints (e.g., `call:byKey.get` in `mcp/lens.js`) with `state: "inferred", confidence: "low"`. Architectural transferability to Rust/Blood/SQLite WAL in HIVE MIND is an engineering inference, not observed runtime equivalence.
- **Limitations & Unknowns:**
  - REA parsed JavaScript/TypeScript/HTML strictly as inert text; no bundle bootstrap, Next.js server, or embedding model was executed.
  - `mapme_dist` semantic graph hit REA's 100,000-node cap (`truncated: true`).
  - Runtime embedding latency and real-world recall precision/recall curves of `bge-small` on large vaults were not executed in this static pass (`UNKNOWN` at runtime; bench numbers must be measured directly on HIVE MIND's Rust/Blood stack).

---

## 2. Hybrid Retrieval Pipeline (Observed Reality vs. Common Assumption)

> **Critical Observation:** Contrary to common assumption, MapMe does **NOT** use SQLite FTS5 or Reciprocal Rank Fusion (RRF). Its retrieval engine (`src/index/search.ts`, `bm25.ts`, `ppr.ts`, `quant.ts`, `ivf.ts`, `hnsw.ts`) is a pure TypeScript **5-signal weighted linear blend** over rebuildable derived planes (files remain the sole source of truth).

### 2.1 Signals, Default Weights & Availability Renormalization

Defined in `src/index/types.ts` and `src/index/search.ts`:

```text
DEFAULT_WEIGHTS = {
  vector:  0.45,
  bm25:    0.30,
  graph:   0.15,
  recency: 0.05,
  persona: 0.05
}
```

When any signal is unavailable (e.g., offline without an embedder, or no graph adjacency), `activeWeights(weights, avail)` **drops** the unavailable signal and renormalizes the surviving weights so $\sum w_i = 1.0$:

$$w'_i = \frac{w_i \cdot \mathbb{1}[\text{avail}_i]}{\sum_{j} w_j \cdot \mathbb{1}[\text{avail}_j]}$$

Every `ScoredHit` discloses:
- `breakdown`: raw per-signal scores in $[0, 1]$
- `contributions`: $c_i = w'_i \cdot s_i$ (pre age-damp)
- `signals`: `{ weights: w', availability }`
- `score`: computed directly as `(c.vector + c.bm25 + c.graph + c.recency + c.persona) * (ageDamp ?? 1)` so the audit identity $\left(\sum c_i\right) \times \text{ageDamp} \equiv \text{score}$ holds bit-exactly.

### 2.2 Lexical Signal: Unicode + Porter + CJK-Bigram Okapi BM25

Defined in `src/index/bm25.ts` (and mirrored incrementally by `PostingsBm25`):
- **Constants:** $k_1 = 1.5$, $b = 0.75$.
- **Non-negative IDF:**
  $$\text{IDF}(t) = \ln\!\left(1 + \frac{N - \text{df}(t) + 0.5}{\text{df}(t) + 0.5}\right)$$
- **Term Score:**
  $$\text{BM25}(t, d) = \frac{\text{IDF}(t) \cdot \text{tf}(t, d) \cdot (k_1 + 1)}{\text{tf}(t, d) + k_1 \cdot \left(1 - b + b \cdot \frac{|d|}{\text{avgdl}}\right)}$$
- **Query Normalization:** $\text{bm25\_norm}(d) = \text{raw}(d) / \max_{j} \text{raw}(j) \in [0, 1]$.
- **Tokenization (`tokenize`):**
  1. Unicode `NFKC` + lowercase; separates CJK (`Han|Hiragana|Katakana|Hangul|Bopomofo|\u30fc`) from `[\p{L}\p{M}\p{N}]+`.
  2. CJK runs emit overlapping character bigrams (1-char runs kept as unigrams).
  3. Plain ASCII words are Porter-stemmed (`porter.ts`); accented Latin words emit a diacritic-folded NFKD alias.
  4. Adjacent letter-only non-stopword tokens (no digits — avoids ID/number hapax blowup at 100k docs) emit phrase bigrams `"w1 w2"`.
- **Candidate Window:** `bm25Width = max(k * 5, 50)`, filtered by validity **before** bounding so invalidated/quarantined notes never crowd out valid hits.

### 2.3 Vector Signal: Two-Stage Quantized Coarse-to-Exact + Reconstructable JL-Sketch HNSW/IVF

Defined in `src/index/quant.ts`, `ivf.ts`, `hnsw.ts`:
- **Int8 Symmetric Scalar Quantizer (`Int8Quantizer`):**
  - Binary layout: `[float32 scale (LE, 4B)] [dim signed int8 bytes]`, where $\text{scale} = \max_i |v_i| / 127$.
  - Scoring computes cosine directly over `(float32 query, int8 lane)` without allocating a decoded float array (positive scale cancels in cosine).
- **1-Bit Sign Quantizer (`BinaryQuantizer`):**
  - 8 dims packed per byte (`v[i] >= 0 ? 1 : 0`); Hamming agreement linearly mapped $[0, 1] \to [-1, 1]$.
- **Reconstructable Prefilter (`ivf.ts` + `hnsw.ts`):**
  - Below `IVF_MIN_COUNT = 256` (`HNSW_MIN_COUNT = 256`): exact linear scan.
  - At $\ge 256$: deterministic Johnson-Lindenstrauss projection to `IVF_PROJ_DIM = 96` seeded by `(dim, projDim)` via `mulberry32`, indexed by deterministic HNSW (`M = 16`, `M0 = 32`, `efConstruction = 48`, `efSearch = 64`, FNV-1a hashed level from sketch bytes so `rm -rf index/ && rebuild` is byte-reproducible).
  - At $\ge 20,000$ (`IVF_CLUSTER_MIN`): deterministic 4-iteration k-means inverted lists over 2,048-vector subsample.
- **Exact Rerank & Normalization:** Top `candidateWidth = max(k * 5, 50)` valid coarse candidates are exact-scored and normalized from $[-1, 1] \to [0, 1]$ via $(\cos(q, d) + 1) / 2$.

### 2.4 Graph Signal: Multi-Hop Personalized PageRank (PPR)

Defined in `src/index/ppr.ts` and `src/index/search.ts`:
- **Seeding:** Up to `GRAPH_SEED_NOTE_LIMIT = 5` distinct strong notes from BM25 + vector top hits whose lexical+vector evidence passes `seedFloor`.
- **Algorithm:** Sparse frontier power iteration over bidirectional weighted adjacency (`damping = 0.85`, `iterations = 20`):
  $$r^{(t+1)} = (1 - d) \cdot s + d \cdot \left( P^\top r^{(t)} + \left(\sum_{u \in \text{dangling}} r^{(t)}_u\right) s \right)$$
  Normalized by $\max_v r_v$ into $[0, 1]$.
- **Expansion Semantics:** Every node with $\text{PPR}(v) > 0$ has its chunks **added** to the candidate set (true graph expansion, not just re-scoring existing candidates).

### 2.5 Temporal, Trust & Diversity Rules

- **Recency Decay:** Exponential half-life $T_{1/2} = 90\text{ days}$ (`HALF_LIFE_MS = 7,776,000,000`):
  $$\text{recency}(d) = 0.5^{\max(0, t_{\text{ref}} - t_d) / T_{1/2}}$$
- **Bi-Temporal Validity (`src/vault/validity.ts`):**
  - **Event axis:** `valid_from` / `valid_until` (when the fact was true in the world).
  - **Record axis:** `recorded_at` (fallback `created`) .. `superseded_at` (legacy fallback `valid_until`).
  - **Default mode:** excludes `archived_at`, active `quarantined` status, `superseded_by`, or `now >= valid_until`. Provisional notes older than 30 days are damped by `PROVISIONAL_AGE_DAMP = 0.7`.
  - **As-of mode (`asOf = T`):** retrieves notes believed and event-valid at $T$, not yet archived/quarantined at $T$, with **no** provisional age damp and recency anchored $\le T$.
- **Relevance Floor & Diversity:** Implicit floor `DEFAULT_MIN_SCORE = 0.45` applies only when the vector signal is active with `DEFAULT_WEIGHTS` (exempting graph-expanded hits with `breakdown.graph > 0`). Deduplicates to **1 highest-scoring chunk per note** before taking top-$k$.

---

## 3. Obsidian-Compatible Vault Layout, Frontmatter & Wikilinks

### 3.1 Vault Skeleton & Hardening (`src/vault/init.ts`)

```text
<vault-root>/
├── MEMORY_SCHEMA.md        # Immutable vault constitution (verified exact match)
├── index.md                # Generated catalog (header-guarded; never user truth)
├── .gitignore              # Device-local ignores (derived index caches)
├── notes/                  # Owner-authored notes (agent write fence denies writes)
├── sources/                # Raw imported sources
├── log/                    # Append-only JSONL ledgers (ops.jsonl, proposals.jsonl, suggestions.jsonl)
└── wiki/
    ├── entities/
    ├── concepts/
    ├── mocs/               # Maps of Content (feed JSON Canvas export)
    ├── insights/           # Saved serendipity insights (always provisional)
    └── procedures/
```

- **Filesystem Safety (`assertSafeVaultSkeleton`):** Uses `lstatSync` to reject symlinks on root, skeleton dirs, reserved files, and `.gitignore`; enforces `nlink === 1` (rejects hardlink escapes) and exclusive `wx` (`0o600`) creation on reserved files.

### 3.2 Frontmatter Schema (`src/vault/schema.ts`, `src/vault/note.ts`)

- **Passthrough Preservation:** `NoteMetaSchema.passthrough()` validates owned keys while preserving arbitrary foreign Obsidian plugin properties.
- **Flat Provenance Keys for Obsidian Properties Compatibility:** Obsidian's Properties panel flags nested YAML objects (like `provenance: { source, reason, at }`) as type mismatches. Writers therefore emit **flat** `provenance_source`, `provenance_reason`, `provenance_at`; readers (`liftNoteFrontmatter`) accept both flat and nested forms.
- **Owned Fields:** `id`, `type` (`note|source|entity|concept|moc|insight|procedure`), `created`, `updated`, `recorded_at`, `tags[]`, `status` (`trusted|provisional|quarantined`), `owner`, `node`, `valid_from`, `valid_until`, `superseded_by`, `superseded_at`, `archived_at`, `quarantined_at`, `quarantine_history[]`, `fsrs_stability_days` (default 90), `edges[]` (`TypedEdge`).
- **CSS Classes Enrichment (`obsidian-enrich.ts`):** Preserves foreign `cssclasses`, appends trust/invalidation classes, and generates a JSON Canvas 1.0 grid mapping every `moc` note to its resolved wikilink members. *(In HIVE MIND Cortex, prefix classes `hive-cortex-*`, never `mapme-*`.)*

### 3.3 Wikilink Parsing & Typed Edges as Body Wikilinks

Observed in `src/vault/wikilink-parse.ts`, `src/vault/obsidian-links.ts`, `src/vault/links.ts`, and `src/librarian/proposals.ts`:
- **Obsidian 1.14.4 Exact Link Syntax:**
  - Regex: `/(!?)\[\[([^\]|#]*?)((?:#[^\]|]*)?)(\|[^\]]*)?\]\]/g` after masking code fences, inline code, Markdown links `[...](...)`, and autolinks `<https://...>`.
  - Splits at the **first `#` only** (`href.trim()`, target before `#` is NOT trimmed afterward); `^` is NOT a split character.
  - **Resolution Pitfall:** Obsidian resolves `[[target]]` by vault path or unique basename — **NOT** by frontmatter `id`. A link pointing only to a frontmatter `id` shows as unresolved in Obsidian (`mapme-id-only`).
  - **Deterministic Internal Resolver Order:** exact vault path → extensionless vault path → exact frontmatter `id` → unique NFC-lowercase basename (unqualified targets only; never degrades a path containing `/` to a different folder's basename).
- **Typed Edges (`relates_to`, `part_of`, `contradicts`, `derived_from`):**
  - Stored structurally in YAML `edges[]` with `{ to, type, confidence, confirmed, reason, invalidated_at?, invalidated_by? }`.
  - **Obsidian Graph Mirroring (`proposals.ts:209`):** Because Obsidian's native Graph View ignores YAML frontmatter `edges[]` and only renders body `[[wikilinks]]`, confirming an edge **also** appends `See also: [[<target-path-without-md>]]` to the note body (if the body does not already link to that canonical target).

---

## 4. Review Inbox & Owner-Confirmed Promotion

Observed in `src/librarian/proposals.ts` and `src/serendipity/inbox.ts`:
- **Write Fence & Human-Only Promotion:** Autonomous agents can propose notes (`provisional`) and typed edges (`proposals.jsonl`), but **cannot** self-promote to `trusted` or confirm edges (`AgentPromoteDeniedError`).
- **Union-Merge Safe Append-Only Fold (`proposals.jsonl`):**
  - Deterministic ID: `p-<compact-timestamp>-<sha256(from|to|type|reason)[0..8]>`.
  - Resolution appends a new JSONL line with the same ID (never mutates history).
  - CRDT-like fold rule (`preferRecord`): resolved beats `proposed`; `accepted` dominates `rejected` (since acceptance may have already committed an edge); equal terminal states take later `resolvedAt`.
- **Unified Review Queue (`inbox.ts`):**
  - Aggregates 5 categories: `discovery | memory | link | suggestion | profile`.
  - Supported owner actions: `save | useful | dismiss | snooze | seen | promote | approve | reject | confirm | delete`.
  - **Deterministic Ordering:** newest parsed timestamp first (`Date.parse(at)`), ties broken by code-unit order of `id` (never locale-dependent `localeCompare`).
  - **Fail-Closed Authority:** Every action re-validates live note state, evidence SHA-256 hashes, and owner authority under a file lock before committing; hidden/dismissed/snoozed items cannot be acted on from stale tabs.

---

## 5. Serendipity Cross-Cluster Bridge Discovery

Observed in `src/serendipity/{contracts,candidates,discovery}.ts`:
- **Bounded Candidate Generation (`candidates.ts`):**
  - Hard bounds: `MAX_ANCHORS = 4`, `MAX_NEIGHBORS_PER_ANCHOR = 24`, `MAX_CANDIDATES = 12`, `MAX_QUOTE_LENGTH = 1600`.
  - Never scans the entire vault or enumerates neighbor-to-neighbor pairs; operates strictly on pre-retrieved bounded anchor/neighbor sets.
  - Sanitization validates every note's 64-hex SHA-256 body hash and drops paths with conflicting projections fail-closed.
  - **Three Discovery Modes:**
    1. `resurface`: shared non-stopword term overlap between anchor and neighbor (`score = min(1, 0.5 + |shared|/10)`).
    2. `unblock`: earlier blocker regex (`blocked|gap|missing|stalled|...`) matched with a chronologically later capability regex (`built|enable|implement|support|...`) (`+0.2` score bonus).
    3. `combine`: blocker anchor connected to 3 distinct-role `trusted` entity/card notes (`score = min(1, 0.7 + sum(shared)/30)`).
  - **Deterministic Fallback (`fallbackDiscovery`):** When no reasoning model is available, `combine` downgrades to `resurface` — deterministic code never fabricates a composition claim and explicitly lists limitations.
- **Strict Grounding & Credential Gate (`discovery.ts`):**
  - Requires 2–8 distinct active source notes, exact `sha256(body)` match, literal substring occurrence of every quoted passage in its source body, unchanged trust tier, and zero credentials across all payload fields and source notes.
  - Saving a discovery writes a `type: insight`, `status: provisional` note with `derived_from` edges; **saving never auto-promotes**.

---

## 6. Credential & Secret Safety Scanner

Observed in `src/credential-safety.ts`:
- **Authoritative-Preserving, Served-Only Redaction:** Never mutates original owner files; redacts served projections and API/JSON payloads with `[REDACTED CREDENTIAL]`.
- **Two-Layer Rule Set:**
  - `SERVED_ONLY_PATTERNS` (run first so wide envelopes aren't fragmented): PEM/PGP private key blocks (including truncated/unterminated pastes to EOF), labeled key/value assignments (bare, quoted JSON/YAML/Python, or Markdown bold `**Password:**` with $\ge 16$-char values), `Authorization: Bearer|Basic|Token|Bot ...` headers, standalone `Bearer <20+ chars>`, and URL `user:password@` userinfo.
  - `CREDENTIAL_PATTERNS`: GitHub (`gh[pousr]_`, `github_pat_`), OpenAI/Anthropic/OpenRouter (`sk-...`), xAI (`xai-...`), Stripe/Slack/GitLab/HF/npm/Groq/Google OAuth (`sk_live_`, `whsec_`, `xox*`, `glpat-`, `hf_`, `npm_`, `gsk_`, `ya29.`), Google API (`AIza...`), AWS (`AKIA|ASIA`), JWTs (`eyJ...`), and labeled assignments.
- **Percent-Encoding Bypass Defense:** Iteratively decodes ASCII `%XX` escapes up to `MAX_PERCENT_DECODE_DEPTH = 4`, projects matched spans back to exact original source offsets via binary search (`sourceSpan` + `markedSource`), and **fails closed** (redacting from that line to EOF) if ASCII escapes still remain after depth 4.
- **Cross-Boundary Slice Redaction (`redactCredentialTextSlices`):** Computes credential spans over the complete document before projecting onto served chunks so a secret split across chunk boundaries cannot leak.
- **JSON Key + Value Redaction (`redactCredentialValues`):** Redacts keys matching `CREDENTIAL_NAME` (suffix vocabulary like `aws_secret_access_key`, `apiKey`, `x-api-key`) along with any non-empty string value regardless of length, resolving key collisions deterministically as `[REDACTED CREDENTIAL] (2)`, etc.

---

## 7. `/map` Interactive Graph UI Architecture

Observed in `web/app/map/{MemoryMap.tsx,force-sim.ts,canvas-geometry.ts}` and `web/lib/graph-service.ts`:
- **Derived Graph Projection (`graph-service.ts`):** Computes `{ generatedAt, nodes, edges }` on demand from vault notes + serve-receipt JSONL counts. Node radius scales sublinearly with usage: `r = 6 + 2 * sqrt(serveCount)`.
- **Force Simulation (`force-sim.ts`):** Pure deterministic Euler integrator (no randomness): circular initial seeding (`radius = 240`), $O(N^2)$ pairwise repulsion (`repulsion = 2000`, `minDist = 1`), Hooke spring edges (`springLength = 80`, `springK = 0.02`), velocity damping (`0.85`), rectangular canvas containment, and cooling termination (`MAX_SIMULATION_STEPS = 2000`, `COOL_EPSILON = 0.05`).
  - *Identified Scaling Limitation:* $O(N^2)$ naive pairwise repulsion bottlenecks above ~500 nodes — HIVE MIND Cortex upgrades this to **Barnes-Hut quadtree $O(N \log N)$** (in Rust + Blood + Canvas) with `d3-force`-calibrated parameters (see [`obsidian-force-graph-dossier.md`](obsidian-force-graph-dossier.md)).
- **Accessibility & UX Patterns Worth Adopting:**
  - `prefers-reduced-motion: reduce` pre-converges the simulation synchronously before painting once.
  - Bi-temporal `asOf` slider filters nodes/edges in place without re-seeding positions.
  - Border-aware `canvasContentRect()` coordinate transform + coarse-pointer (`12px` minimum CSS hit radius) touch hit-testing.
  - Bounded accessible node browser (`MAX_ACCESSIBLE_MATCHES = 250`, `NODE_PAGE_SIZE = 25`) paired with canvas selection.
