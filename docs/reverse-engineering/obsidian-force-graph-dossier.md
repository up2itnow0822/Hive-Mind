# Reverse-Engineering Dossier: Obsidian Open Formats & `force-graph` / `d3-force`

> **Purpose:** Evidence-backed specification and rendering architecture dossier covering:
> 1. **Obsidian Open Formats** (`targets/obsidian-skills`): JSON Canvas 1.0 (`.canvas`), Obsidian Bases (`.base`), Obsidian Flavored Markdown (wikilinks, properties, tags, embeds, callouts).
> 2. **Obsidian Release & Plugin Ecosystem** (`targets/obsidian-releases`): compatibility conventions for HIVE MIND vault interoperability.
> 3. **`vasturiano/force-graph` v1.52.1 & `d3-force` / `d3-force-3d`** (`targets/force-graph`): REA-verified Canvas rendering pipeline, hit-testing, physics math, and animation controls for HIVE MIND Cortex Graph.

---

## 1. REA Evidence Ledger (`targets/force-graph/src`)

Executed via REA CLI `7.2.0` (`analyze-javascript-application --detail complete --json`) under Node.js `v24.24.0`. Raw Evidence retained at `/Users/billwilson/projects/hive-cortex-work/rea-evidence/force-graph-src-evidence.json`; compact summary in [`rea-evidence-summary.json`](rea-evidence-summary.json).

| Field | Value |
|---|---|
| **REA Evidence ID** | `ev_ca166771566658b380bb215ee46338ff7d95beeb21ed34b267bbff9e660751b0` |
| **Root Artifact SHA-256** | `39ec851d7427dca40a94c3b5761cdf2e3a23a485ae92eff90fbf0213e7f643c8` |
| **Inventory Manifest ID** | `agm_fdeb6d1b9f9322f28a448b4eb7bdf4985933ce44ac09bd9b1b5ead00044d9012` |
| **Inventory Graph SHA-256** | `94dca86eb9ea9bd51759811eececdef1a48a6e991939e8866474f5937fc4957f` |
| **Files Parsed / AST Nodes** | 7 / 7 JS files (61,132 bytes), 9,186 AST nodes, 0 parse failures |
| **Application Graph** | 66 nodes (58 `javascript-module`, 7 `javascript-asset`, 1 `artifact`) / 76 edges (`imports`: 55, `contains`: 14, `exposes`: 7) |
| **Semantic Graph** | 5,339 nodes (complete, non-truncated) |
| **Integrity Contradictions** | 0 |

### Epistemic Classification

- **Observed:** `targets/force-graph/package.json` (v1.52.1), `src/force-graph.js` (669 LOC), `src/canvas-force-graph.js` (569 LOC), `src/dagDepths.js`, `src/color-utils.js`; official Obsidian specs in `targets/obsidian-skills/plugins/obsidian/skills/{json-canvas,obsidian-bases,obsidian-markdown}/`; release registries in `targets/obsidian-releases/`.
- **Derived:** REA static dependency graph (`force-graph.js` → `canvas-force-graph.js` → `d3-force-3d`, `bezier-js`, `canvas-color-tracker`, `d3-zoom`, `d3-drag`, `kapsule`, `@tweenjs/tween.js`).
- **Inferred:** Performance comparison between RGB shadow-canvas pixel hit-testing vs. spatial quadtree hit-testing at 10k+ nodes in HIVE MIND's zero-dependency `/ui` Canvas renderer.
- **Limitations & Unknowns:** REA analyzed `force-graph` statically without executing a browser frame loop. Exact FPS of HIVE MIND's Canvas renderer at 10k+ nodes is `UNKNOWN` until benchmarked by `ui-graphics` and `critic`.

---

## 2. JSON Canvas 1.0 Specification (`.canvas`)

Sourced from `targets/obsidian-skills/plugins/obsidian/skills/json-canvas/SKILL.md` (conforming to `https://jsoncanvas.org/spec/1.0/`).

### 2.1 Top-Level Schema

```json
{
  "nodes": [],
  "edges": []
}
```

- Array order in `nodes` defines **z-index**: index `0` is bottom layer (place `group` containers before child nodes), last element is top layer.
- Coordinates use an infinite 2D plane (`x` right, `y` down; `(x, y)` is top-left corner; negative values allowed; align to 10px/20px grid; 50–100px node spacing; 20–50px group padding).

### 2.2 Node Types & Attributes

All nodes require: `id` (unique 16-char lowercase hex string, 64-bit random/hash), `type` (`"text" | "file" | "link" | "group"`), `x` (int), `y` (int), `width` (int), `height` (int). Optional: `color` (`canvasColor`).

| `type` | Required Fields | Optional Fields | Suggested Dimensions (CJK = 1.5x width) |
|---|---|---|---|
| `text` | `text` (Markdown string) | `color` | Small 200–300×80–150; Med 300–450×150–300; Large 400–600×300–500 |
| `file` | `file` (vault-relative path) | `subpath` (starts with `#`), `color` | 300–500×200–400 |
| `link` | `url` (external URL) | `color` | 250–400×100–200 |
| `group` | *(none beyond generic)* | `label`, `background` (path), `backgroundStyle` (`"cover" \| "ratio" \| "repeat"`), `color` | Encloses children + 20–50px padding |

### 2.3 Edge Attributes & Colors

| Field | Req | Type / Values | Default |
|---|---|---|---|
| `id` | Yes | Unique 16-char lowercase hex string | — |
| `fromNode`, `toNode` | Yes | Existing node `id` | — |
| `fromSide`, `toSide` | No | `"top" \| "right" \| "bottom" \| "left"` | auto |
| `fromEnd`, `toEnd` | No | `"none" \| "arrow"` | `fromEnd: "none"`, `toEnd: "arrow"` |
| `color` | No | `canvasColor`: preset `"1"`(Red), `"2"`(Orange), `"3"`(Yellow), `"4"`(Green), `"5"`(Cyan), `"6"`(Purple) OR `#RRGGBB` hex | theme default |
| `label` | No | Descriptive edge label | — |

### 2.4 Serialization & Validation Invariants (Mandatory for HIVE MIND Export)

1. Always serialize via `serde_json` — never manual string concatenation (prevents unescaped `"` in `text`/`file` and double-escaped `\\n` pitfalls).
2. All `id` values must be globally unique across **both** `nodes` and `edges`.
3. Every `fromNode` and `toNode` must resolve to an existing node in `nodes`.
4. `type`, `fromSide`/`toSide`, `fromEnd`/`toEnd`, and `color` must match the exact spec enums/hex pattern.

---

## 3. Obsidian Bases Specification (`.base`)

Sourced from `targets/obsidian-skills/plugins/obsidian/skills/obsidian-bases/SKILL.md`.

### 3.1 YAML Document Structure

```yaml
filters:
  and:
    - 'file.ext == "md"'
    - not:
        - 'file.hasTag("archived")'

formulas:
  tier_badge: 'if(tier == "perm", "Pinned", tier)'
  age_days: '(now() - file.ctime).days.round(0)'

properties:
  note.tier:
    displayName: "Memory Tier"
  note.q_value:
    displayName: "Q-Value"
  formula.age_days:
    displayName: "Age (Days)"

summaries:
  mean_q: 'values.mean().round(3)'

views:
  - type: table # table | cards | list | map | kanban (Obsidian 1.14+)
    name: "Active Engrams"
    limit: 200
    groupBy:
      property: note.tier
      direction: ASC # MUST be uppercase ASC or DESC
    groupOrder:
      - perm
      - long
      - medium
      - short
      - temp
      - null
    sort:
      - property: note.q_value
        direction: DESC
      - property: file.name
        direction: ASC
    filters:
      and:
        - 'status != "quarantined"'
    order:
      - file.name
      - note.tier
      - note.q_value
      - formula.age_days
    summaries:
      note.q_value: mean_q
```

### 3.2 Critical Bases Compatibility Rules

1. **Three Property Namespaces:** `note.<prop>` (frontmatter), `file.<prop>` (`name`, `basename`, `path`, `folder`, `ext`, `size`, `ctime`, `mtime`, `tags`, `links`, `backlinks`, `embeds`, `properties`, `file`), and `formula.<name>`.
   - **Pitfall:** Top-level `properties:` display config **requires** the `note.` prefix (`note.tier:`), or Obsidian silently ignores `displayName`.
2. **Filter Combinators:** Single expression string OR recursive object with **exactly one** key: `and`, `or`, or `not`.
3. **Duration Math:** `dateA - dateB` produces a `Duration`, not a `Number`. Always project `.days` / `.hours` / `.minutes` / `.seconds` / `.milliseconds` before calling `.round(n)`.
4. **Sort Direction:** Must be uppercase `ASC` or `DESC` (lowercase is silently ignored).
5. **15 Built-In Summaries:** `Average`, `Min`, `Max`, `Sum`, `Range`, `Median`, `Stddev` (Number); `Earliest`, `Latest`, `Range` (Date); `Checked`, `Unchecked` (Boolean); `Empty`, `Filled`, `Unique` (Any).
6. **YAML Quoting:** Single-quote formulas containing double quotes (`'if(done, "Yes", "No")'`); quote strings containing `: `, trailing `:`, or ` #`.
7. **Embedding:** `![[HiveCortex.base]]`, `![[HiveCortex.base#Active Engrams]]`, or inline fenced ` ```base ` code blocks (where `this` binds to the containing note).

---

## 4. Obsidian Markdown, Properties & Ecosystem Interoperability

### 4.1 Obsidian Flavored Markdown (`obsidian-markdown`)

- **Frontmatter Properties:** Flat scalar/list YAML (`Text`, `Number`, `Checkbox`, `Date`, `Date & Time`, `List`, `Tags`). Wikilinks inside YAML MUST be quoted (`"[[Other Note]]"`), otherwise YAML parses nested arrays.
- **Tags:** `#tag` or `#nested/tag`; must contain at least one non-numeric character (`#1984` invalid, `#1984book` valid); space terminates a tag.
- **Wikilinks & Embeds:** `[[Note]]`, `[[Note|Alias]]` (escape pipe inside tables as `[[Note\|Alias]]`), `[[Note#Heading]]`, `[[Note#^block-id]]`, `![[Embed]]`. Bare `[[Alias]]` does NOT resolve; links resolve by file path/name.
- **Vault Config (`.obsidian/app.json` — read-only respect):** `useMarkdownLinks` (default `false` → wikilinks), `newLinkFormat` (`shortest|relative|absolute`), `attachmentFolderPath`, `newFileLocation`. Never overwrite user `.obsidian/` settings during sync.

### 4.2 Obsidian Release & Plugin Ecosystem (`targets/obsidian-releases`)

Observed directly in `targets/obsidian-releases`:
- **Desktop Release (`desktop-releases.json`):** `latestVersion: "1.16.2"`, `minimumVersion: "1.1.9"`, SHA-256 hash + RSA/Ed signature verified `.asar.gz`.
- **Ecosystem Scale:** **12,409** community plugins (`community-plugins.json`), **1,220** community CSS themes (`community-css-themes.json`), **175** removed plugins (`community-plugins-removed.json`).
- **Plugin Distribution Contract (`README.md`):**
  - Registry entries carry `{ id, name, author, description, repo }`.
  - Obsidian fetches `manifest.json` (version & `minAppVersion`) and `versions.json` (compatibility map) from repo, then downloads `manifest.json`, `main.js`, and optional `styles.css` from the GitHub Release tag matching `manifest.json#version`.
- **Interoperability Implications for HIVE MIND Vault Sync:**
  1. **Foreign Key Preservation:** With 12,409+ plugins (Dataview, Templater, Kanban, Excalidraw, etc.), arbitrary frontmatter keys and `.obsidian/` files MUST be preserved untouched (passthrough YAML merge, never wipe unknown keys).
  2. **Flat Scalar Frontmatter:** Always emit flat HIVE MIND metadata keys (`hive_id`, `hive_tier`, `hive_q_value`, `hive_privacy`, `provenance_source`, `provenance_at`) so Obsidian Properties and Bases `.base` views index every engram natively with zero type warnings.
  3. **Pure Open-Format Files:** Emitting standard `.md` + `[[wikilinks]]`, JSON Canvas 1.0 (`.canvas`), and Obsidian Bases (`.base`) gives zero-plugin compatibility with Obsidian 1.14+ out of the box.

---

## 5. `d3-force` Physics & `vasturiano/force-graph` Rendering Architecture

Observed in `targets/force-graph/src/force-graph.js` and `src/canvas-force-graph.js` (v1.52.1, depending on `d3-force-3d`, `d3-zoom`, `d3-drag`, `bezier-js`, `canvas-color-tracker`, `@tweenjs/tween.js`).

### 5.1 Force Simulation Parameters & Physics Math

`canvas-force-graph.js` initializes a `d3ForceSimulation()` with four forces:

| Force / Parameter | Default Value | Exact Mathematical Model |
|---|---|---|
| `alpha` | `1.0` (on reheat) | Cooling temperature; decays each tick: $\alpha_{t+1} = \alpha_t + (\alpha_{\text{target}} - \alpha_t) \cdot \alpha_{\text{decay}}$ |
| `d3AlphaDecay` | `0.0228` | $1 - 0.001^{1/300} \approx 0.02276$; cools from `1.0` to `0.001` in ~300 ticks |
| `d3AlphaMin` | `0` (d3 default `0.001`) | Stops ticking when $\alpha < \alpha_{\min}$ |
| `d3AlphaTarget` | `0` (`0.3` during node drag) | Keeps simulation alive softly while dragging a node |
| `d3VelocityDecay` | `0.4` | Friction multiplier: $v \leftarrow v \cdot (1 - \text{velocityDecay}) = 0.6 v$ |
| `forceManyBody` (charge) | `strength = -30`, `theta = 0.9` | **Barnes-Hut Quadtree** $O(N \log N)$ approximation: if cell width $s / d < \theta$, treat subtree as single center-of-mass body with force $F = \alpha \cdot \text{strength} / d^2$ (clamped `distanceMin = 1`, `distanceMax = ∞`) |
| `forceLink` | `distance = 30`, `iterations = 1` | Spring constraint weighted by bias $b = \frac{\deg(u)}{\deg(u) + \deg(v)}$ and default strength $k = \frac{1}{\min(\deg(u), \deg(v))}$ |
| `forceCenter` | `(0, 0)`, `strength = 1` | Translates mean centroid toward origin without distorting relative velocities |
| `forceCollide` | optional (`radius = r + pad`) | Quadtree iterative overlap resolution preventing label/node overlap |
| `forceRadial` (`dagRadial`) | active in `radialin`/`radialout` | Pulls nodes to concentric rings $r = \text{depth} \cdot \text{dagLevelDistance}$ |
| `warmupTicks` / `cooldownTicks` / `cooldownTime` | `0` / `Infinity` / `15000 ms` | Synchronous warmup before frame 1; hard time/tick cutoff so idle graphs consume 0% CPU |

### 5.2 HTML5 Canvas Rendering & Interaction Pipeline

Key patterns extracted from `force-graph.js` + `canvas-force-graph.js`:

1. **High-DPI Retina Scaling (`adjustCanvasSize`):**
   - Backing store set to `width * devicePixelRatio` × `height * devicePixelRatio`; CSS size remains `width px` × `height px`.
   - `resetTransform(ctx)` restores `ctx.setTransform(pxRatio, 0, 0, pxRatio, 0, 0)` before applying camera `ctx.translate(t.x, t.y); ctx.scale(t.k, t.k)`.
   - Exact coordinate conversion:
     - `graph2Screen(x, y) = { x: x * k + tx, y: y * k + ty }`
     - `screen2Graph(sx, sy) = { x: (sx - tx) / k, y: (sy - ty) / k }`
2. **Camera Controls & Auto-Fit (`zoomToFit`, `centerAt`, `zoom`):**
   - Initial scale heuristic: `ZOOM2NODES_FACTOR / Math.cbrt(N)` (`ZOOM2NODES_FACTOR = 4`).
   - `zoomToFit(duration, padding)`: computes node bbox `[x_i ± r_i, y_i ± r_i]`, sets `k = min((W - 2p) / dx, (H - 2p) / dy)`, and quadratic-out tweens center + zoom.
   - Clamped scale extent: `[minZoom = 0.01, maxZoom = 1000]`.
3. **Hit-Testing Architecture (Shadow Canvas vs. Spatial Quadtree):**
   - *Observed in `force-graph`:* Renders a second offscreen `shadowCanvas` (`willReadFrequently: true`) with unique 24-bit RGB `__indexColor` IDs per node and link (`canvas-color-tracker`), throttled to `HOVER_CANVAS_THROTTLE_DELAY = 800 ms`, padding nodes by `+1 / globalScale` and links by `+2 + linkHoverPrecision(4)` for anti-aliasing tolerance. Single `getImageData(px * dpr, py * dpr, 1, 1)` gives $O(1)$ hover lookup for arbitrary curved links and custom shapes.
   - *Architectural Tradeoff for HIVE MIND Cortex:* For HIVE MIND's self-contained Rust-served `/ui` (zero external npm bundles), **quadtree spatial hit-testing** for nodes + **screen-space distance-to-quadratic-Bezier** for hovered/selected edges avoids double-painting a 10k-node shadow canvas and eliminates `getImageData` GPU readback stalls, while preserving $O(\log N)$ lookup and exact click/drag precision!
4. **Batched Stroke Rendering & Curved / Self-Loop Links (`paintLinks`):**
   - Groups visible links by `(color, width, lineDash)` via `indexBy` and issues **one `beginPath() ... stroke()` call per group** (huge Canvas2D draw-call reduction).
   - Line width scaled inversely with zoom (`width / globalScale`) to preserve crisp hairlines.
   - Curved links use a midpoint perpendicular quadratic control point:
     $$P_c = \frac{P_s + P_e}{2} + (L \cdot \text{curvature}) \cdot (\cos(\theta - \pi/2), \sin(\theta - \pi/2))$$
   - Self-loops (`L == 0`) use cubic Bezier curves with `d = curvature * 70`.
5. **Directional Arrows & Animated Link Photons (`paintArrows`, `paintPhotons`):**
   - Arrowheads (`ARROW_WH_RATIO = 1.6`, `ARROW_VLEN_RATIO = 0.2`) placed along exposed segment `[startR + arrowLen, L - endR]` at `relPos` (default `0.5`).
   - Animated particles ("photons" — ideal for visualizing HIVE MIND **spreading activation** & **stigmergy pheromone trails**!) advance `__progressRatio += particleSpeed` along straight or quadratic Bezier paths; single-hop particles (`emitParticle`) pulse once and clean up automatically.
6. **LOD Labels, Node Drag Pin/Unpin & Idle Pause:**
   - **LOD Labels:** Only draw text labels when `globalScale >= threshold` (or node is hovered/selected/hub `Perm`), scaling font size `fontSize = clamp(12 / globalScale, 3, 14)` so text never overlaps at macro zoom.
   - **Drag Pin/Unpin:** `DRAG_CLICK_TOLERANCE_PX = 5` separates click from drag; dragging sets `fx = x, fy = y` and `d3AlphaTarget(0.3)`; optional pin toggle keeps `fx`/`fy` locked across ticks, double-click or unpin clears `fx = fy = undefined`.
   - **Idle Power Efficiency (`autoPauseRedraw: true`):** Only repaints when simulation is running, photons are active, or `needsRedraw` is dirtied by zoom/pan/hover/WebSocket event.
