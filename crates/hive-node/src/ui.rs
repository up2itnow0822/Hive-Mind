use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{Html, IntoResponse};

/// Embedded zero-build Live Hive Commercial Control Plane UI served directly from `hived` at `GET /ui`.
/// Includes strict CSP & anti-framing headers, 4-step Asserted Interactive Tour, Server-Side 100k+
/// Memory Inspector (full-text search, filter, sort, pagination, named 12-feature score breakdown,
/// reinforcement & tier history, dependency graph, authorized Correct/Pin/Quarantine/Forget/Delete/Restore),
/// Side-by-Side Contradiction Resolver, Source Provenance & Transitive Revocation, Matched-Task ROI
/// & Cost Report (JSON/CSV export), Cross-Agent Migration Workbench (4 ecosystems + dry-run/rollback),
/// Federation Consent & Durable Egress Audit Log, Anchored Verified Backup, and `/v1/events` WS feed.
pub async fn visualizer_html() -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    (headers, Html(HIVE_UI_HTML.replace("__HIVE_VERSION__", env!("CARGO_PKG_VERSION"))))
}

const HIVE_UI_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>HIVE MIND — Sovereign Agent Memory Control Plane</title>
  <style>
    :root {
      --bg: #080c14;
      --card: #101726;
      --card2: #0c1322;
      --border: #1e2b45;
      --text: #e6edf7;
      --muted: #8a9bb5;
      --accent: #f59e0b;
      --teal: #14b8a6;
      --blue: #3b82f6;
      --purple: #a855f7;
      --red: #ef4444;
      --green: #22c55e;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
      background: radial-gradient(circle at top right, #16223d, var(--bg) 55%);
      color: var(--text); min-height: 100vh; padding: 20px;
    }
    header {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 12px; padding-bottom: 14px; border-bottom: 1px solid var(--border); margin-bottom: 14px;
    }
    h1 { margin: 0; font-size: 1.35rem; letter-spacing: 0.06em; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .pill {
      font-size: 0.72rem; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border);
      background: #162035; color: var(--muted); font-family: ui-monospace, monospace;
    }
    .pill.live { border-color: var(--green); color: var(--green); }
    .pill.warn { border-color: var(--accent); color: var(--accent); }
    .pill.danger { border-color: var(--red); color: #fca5a5; }
    .tabs {
      display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 16px;
      border-bottom: 1px solid var(--border); padding-bottom: 10px;
    }
    .tab-btn {
      background: #111a2e; color: var(--muted); border: 1px solid var(--border);
      border-radius: 9px; padding: 7px 14px; font-size: 0.82rem; font-weight: 600; cursor: pointer;
    }
    .tab-btn.active {
      background: linear-gradient(135deg, rgba(245,158,11,0.22), rgba(20,184,166,0.16));
      color: var(--text); border-color: var(--accent);
    }
    .tab-pane { display: none; }
    .tab-pane.active { display: block; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px; }
    .tour-banner {
      background: linear-gradient(135deg, rgba(245,158,11,0.12), rgba(20,184,166,0.10));
      border: 1px solid rgba(245,158,11,0.45); border-radius: 12px; padding: 14px 16px;
      margin-bottom: 16px; display: none;
    }
    .tour-banner.open { display: block; }
    .tour-steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 8px; margin-top: 10px; }
    .tour-step { padding: 8px 10px; border-radius: 8px; background: rgba(8,12,20,0.65); border: 1px solid var(--border); font-size: 0.76rem; }
    .tour-step.done { border-color: var(--green); }
    .tour-step.warn { border-color: var(--accent); }
    .tour-step.fail { border-color: var(--red); }
    .stat-label { font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
    .stat-val { font-size: 1.25rem; font-weight: 700; margin-top: 4px; font-family: ui-monospace, monospace; }
    .two-col { display: grid; grid-template-columns: 1.45fr 1fr; gap: 16px; }
    .even-col { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
    @media (max-width: 960px) { .two-col, .even-col { grid-template-columns: 1fr; } }
    h2 { margin: 0 0 10px 0; font-size: 0.92rem; letter-spacing: 0.04em; color: #cbd5e1; display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
    h3 { margin: 10px 0 6px 0; font-size: 0.82rem; color: #cbd5e1; }
    .tiers { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
    .tier-badge {
      padding: 3px 9px; border-radius: 8px; font-size: 0.72rem; font-weight: 600;
      font-family: ui-monospace, monospace; border: 1px solid var(--border);
    }
    .tier-perm { background: rgba(245,158,11,0.16); color: #fbbf24; border-color: rgba(245,158,11,0.4); }
    .tier-long { background: rgba(168,85,247,0.16); color: #c084fc; border-color: rgba(168,85,247,0.4); }
    .tier-medium { background: rgba(59,130,246,0.16); color: #60a5fa; border-color: rgba(59,130,246,0.4); }
    .tier-short { background: rgba(20,184,166,0.16); color: #2dd4bf; border-color: rgba(20,184,166,0.4); }
    .tier-temp { background: rgba(148,163,184,0.14); color: #94a3b8; }
    .tier-archived { background: rgba(239,68,68,0.12); color: #f87171; }
    .row { display: flex; gap: 8px; margin-bottom: 10px; align-items: center; flex-wrap: wrap; }
    .consent-checks { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 10px; padding: 7px 9px; border-radius: 8px; background: #0c1220; border: 1px solid var(--border); }
    input, select, textarea, button {
      background: #0c1220; color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 7px 10px; font-size: 0.82rem; font-family: inherit;
    }
    textarea { width: 100%; min-height: 90px; font-family: ui-monospace, monospace; font-size: 0.76rem; }
    input[type="text"], input:not([type]) { flex: 1; min-width: 150px; }
    input[type="checkbox"] { width: auto; accent-color: var(--accent); }
    button {
      background: linear-gradient(135deg, #d97706, #f59e0b); color: #0b0f17;
      font-weight: 700; border: none; cursor: pointer;
    }
    button.sec { background: #1e293b; color: var(--text); border: 1px solid var(--border); font-weight: 500; padding: 5px 9px; font-size: 0.74rem; }
    button.danger { background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.4); }
    button.good { background: rgba(34,197,94,0.16); color: #86efac; border: 1px solid rgba(34,197,94,0.4); }
    label.check { font-size: 0.74rem; color: var(--muted); display: inline-flex; align-items: center; gap: 5px; cursor: pointer; }
    canvas#swarmGraph {
      width: 100%; height: 260px; background: radial-gradient(circle at center, #0e182e, #070b13);
      border: 1px solid var(--border); border-radius: 10px; display: block; cursor: pointer;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.77rem; }
    th, td { text-align: left; padding: 6px 5px; border-bottom: 1px solid #1a2436; vertical-align: top; }
    th { color: var(--muted); font-size: 0.68rem; text-transform: uppercase; position: sticky; top: 0; background: var(--card); z-index: 1; }
    .feed {
      max-height: 210px; overflow-y: auto; font-family: ui-monospace, monospace;
      font-size: 0.73rem; display: flex; flex-direction: column; gap: 6px;
    }
    .event-item { padding: 7px 9px; border-radius: 8px; background: #0d1424; border-left: 3px solid var(--teal); }
    .event-item.threat { border-left-color: var(--red); }
    .event-item.reconfig { border-left-color: var(--accent); }
    .event-item.ok { border-left-color: var(--green); }
    .qbar { width: 46px; height: 6px; background: #1e293b; border-radius: 99px; overflow: hidden; display: inline-block; vertical-align: middle; margin-right: 4px; }
    .qfill { display: block; height: 100%; background: var(--teal); }
    .detail-box {
      background: var(--card2); border: 1px solid var(--border); border-radius: 10px;
      padding: 12px; margin-top: 12px; font-size: 0.78rem;
    }
    .conflict-card {
      background: var(--card2); border: 1px solid var(--border); border-radius: 10px;
      padding: 12px; margin-bottom: 12px;
    }
    .side-box {
      background: #080d18; border: 1px solid #1d2a44; border-radius: 8px; padding: 10px; font-size: 0.78rem;
    }
    .mono { font-family: ui-monospace, monospace; }
    .muted { color: var(--muted); }
  </style>
</head>
<body>
  <header>
    <h1>
      HIVE MIND
      <span id="verBadge" class="pill">v__HIVE_VERSION__</span>
      <span id="nodeId" class="pill">connecting...</span>
      <span id="pubKey" class="pill">ed25519: ...</span>
      <span id="consentBadge" class="pill live">consent: local_only</span>
    </h1>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
      <span id="wsState" class="pill">WS: connecting</span>
      <button class="sec" id="btnTour">60s Interactive Tour</button>
      <button class="sec" id="btnBackup">Verified Backup</button>
      <button class="sec" id="btnSleep">Run Nurse-Bee Sleep</button>
      <button class="sec" id="btnRefresh">Refresh</button>
    </div>
  </header>

  <section id="tourBanner" class="tour-banner">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
      <div>
        <strong>🐝 First-Run Interactive Demonstration</strong>
        <span style="color:var(--muted);font-size:0.8rem;margin-left:8px;">Asserted live walkthrough using disposable notes (equal tier/kind/importance), identical before/after queries, measured egress delta, and anchored backup verification.</span>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button id="btnRunTour">Run Live 4-Step Walkthrough</button>
        <button class="sec" id="btnCleanupTour" style="display:none;">Archive Tour Notes</button>
        <button class="sec" id="btnCloseTour">Dismiss</button>
      </div>
    </div>
    <div id="tourLog" class="tour-steps">
      <div class="tour-step" id="tourStep1"><strong>1. Store Balanced Pair</strong><br/><span class="muted">Ingest 2 identical-tier disposable notes (proven fix + bad workaround).</span></div>
      <div class="tour-step" id="tourStep2"><strong>2. Cross-Agent Recall</strong><br/><span class="muted">Assert both IDs retrieve &amp; measure real egress byte delta.</span></div>
      <div class="tour-step" id="tourStep3"><strong>3. Outcome Learning</strong><br/><span class="muted">Apply +1.0 / -1.0 feedback, re-run identical query, assert rank #1 &amp; Q shift.</span></div>
      <div class="tour-step" id="tourStep4"><strong>4. Anchored Backup</strong><br/><span class="muted">Create &amp; verify anchored online SQLite snapshot (or explicitly report skipped/failed).</span></div>
    </div>
  </section>

  <section class="grid">
    <div class="card"><div class="stat-label">Active Engrams</div><div id="statActive" class="stat-val">-</div></div>
    <div class="card"><div class="stat-label">Index Strategy</div><div id="statIndex" class="stat-val" style="font-size:1rem;">-</div></div>
    <div class="card"><div class="stat-label">p95 Latency</div><div id="statP95" class="stat-val">-</div></div>
    <div class="card"><div class="stat-label">Wake Budget (K)</div><div id="statK" class="stat-val">-</div></div>
    <div class="card"><div class="stat-label">Lifetime Egress</div><div id="statEgress" class="stat-val">0 B</div></div>
    <div class="card"><div class="stat-label">Immune Antibodies</div><div id="statAb" class="stat-val">-</div></div>
  </section>

  <nav class="tabs" role="tablist">
    <button class="tab-btn active" data-tab="overview">Overview &amp; Memory Inspector</button>
    <button class="tab-btn" data-tab="contradictions">Contradictions <span id="tabConflictBadge" class="pill">0</span></button>
    <button class="tab-btn" data-tab="provenance">Provenance &amp; Revocations</button>
    <button class="tab-btn" data-tab="roi">ROI &amp; Cost Savings</button>
    <button class="tab-btn" data-tab="migration">Cross-Agent Migration</button>
    <button class="tab-btn" data-tab="enterprise">Enterprise Control Plane</button>
  </nav>

  <!-- TAB 1: OVERVIEW & SERVER-SIDE 100K+ MEMORY INSPECTOR -->
  <div id="pane-overview" class="tab-pane active">
    <div class="two-col">
      <div style="display:flex;flex-direction:column;gap:16px;">
        <div class="card">
          <h2>Live Force-Directed Swarm Graph <span id="graphMeta" class="pill">0 nodes · 0 edges</span></h2>
          <canvas id="swarmGraph" width="760" height="260"></canvas>
          <div id="selectedNode" style="margin-top:8px;font-size:0.78rem;" class="muted">Click any engram node to inspect or hard-switch its tier.</div>
        </div>

        <div class="card">
          <h2>Micro-Actor Recall Auction Console (With Source Citations &amp; Score Breakdown)</h2>
          <div class="row">
            <input id="recallInput" type="text" placeholder="Query the hive (local-only by default)..." />
            <select id="slaSelect">
              <option value="reflex">Reflex (10ms)</option>
              <option value="standard" selected>Standard (50ms)</option>
              <option value="deep">Deep (250ms)</option>
            </select>
            <label class="check" title="Requires explicit allow_peer_recall consent on this node">
              <input id="includePeersCheck" type="checkbox" /> Include Peers
            </label>
            <button id="btnRecall">Recall</button>
          </div>
          <div id="recallResults" style="margin-bottom:14px;font-size:0.79rem;" class="muted"></div>

          <h2>
            Server-Side Memory Inspector
            <span id="inspectorMeta" class="pill">0 matching · 0.00ms</span>
          </h2>
          <div id="tierBadges" class="tiers"></div>
          <div class="row">
            <input id="inspQuery" type="text" placeholder="Full-text search (SQLite FTS5 across 100k+ memories)..." />
            <select id="inspTier">
              <option value="all">All Tiers</option>
              <option value="perm">Perm</option>
              <option value="long">Long</option>
              <option value="medium">Medium</option>
              <option value="short">Short</option>
              <option value="temp">Temp</option>
              <option value="archived">Archived</option>
            </select>
            <select id="inspPrivacy">
              <option value="all">All Privacy</option>
              <option value="local_only">local_only</option>
              <option value="abstract_only">abstract_only</option>
              <option value="federated_skill">federated_skill</option>
            </select>
            <select id="inspSort">
              <option value="updated_at">Recently Active</option>
              <option value="q_desc">Highest Confidence (Q)</option>
              <option value="created_desc">Newest First</option>
            </select>
            <label class="check"><input id="inspIncludeDeleted" type="checkbox" /> Deleted/Revoked</label>
            <button class="sec" id="btnInspSearch">Search</button>
          </div>

          <div style="max-height:300px;overflow-y:auto;">
            <table>
              <thead><tr><th>Tier</th><th>Content &amp; Origin</th><th>Q</th><th>Privacy</th><th>Actions</th></tr></thead>
              <tbody id="engramRows"></tbody>
            </table>
          </div>
          <div class="row" style="margin-top:8px;justify-content:space-between;">
            <span id="inspPageInfo" class="muted" style="font-size:0.74rem;">Page 1</span>
            <div style="display:flex;gap:6px;">
              <button class="sec" id="btnInspPrev">← Prev</button>
              <button class="sec" id="btnInspNext">Next →</button>
            </div>
          </div>

          <div id="inspectorDetail" class="detail-box" style="display:none;"></div>
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:16px;">
        <div class="card">
          <h2>Federation Consent &amp; Outbound Egress Audit <span id="egressMeta" class="pill live">0 B lifetime</span></h2>
          <div class="row" style="margin-bottom:6px;">
            <select id="consentModeSelect" style="flex:1;">
              <option value="local_only">local_only (all outbound disabled)</option>
              <option value="explicit_opt_in">explicit_opt_in (opt-in peer recall + discovery only)</option>
              <option value="mesh_enabled">mesh_enabled (peer recall + FL + gossip + discovery)</option>
            </select>
            <button class="sec" id="btnSaveConsent">Apply Consent</button>
          </div>
          <div class="consent-checks">
            <label class="check"><input id="chkRecall" type="checkbox" /> Peer Recall</label>
            <label class="check"><input id="chkFl" type="checkbox" /> FL Updates</label>
            <label class="check"><input id="chkGossip" type="checkbox" /> Peer Gossip</label>
            <label class="check"><input id="chkDiscovery" type="checkbox" /> Peer Discovery</label>
            <label class="check"><input id="chkStripMeta" type="checkbox" checked /> Strip Query Metadata</label>
          </div>
          <div id="backupStatus" style="font-size:0.74rem;margin-bottom:8px;" class="muted"></div>
          <div id="egressFeed" class="feed" style="max-height:150px;">
            <div class="event-item ok">Zero outbound network payloads recorded.</div>
          </div>
        </div>

        <div class="card">
          <h2>Quick Ingest (Create Micro-Actor With Provenance)</h2>
          <div class="row">
            <input id="ingestInput" type="text" placeholder="Store a new local-only memory..." />
            <select id="ingestTier">
              <option value="short" selected>Short</option>
              <option value="temp">Temp</option>
              <option value="medium">Medium</option>
              <option value="long">Long</option>
              <option value="perm">Perm</option>
            </select>
          </div>
          <div class="row" style="margin-bottom:0;">
            <input id="ingestSourceId" type="text" placeholder="Optional source_id (e.g. adr:0042 or docs/runbook.md)" />
            <select id="ingestSourceType">
              <option value="manual">manual</option>
              <option value="file">file</option>
              <option value="url">url</option>
              <option value="conversation">conversation</option>
              <option value="tool_output">tool_output</option>
            </select>
            <button id="btnIngest">Store</button>
          </div>
        </div>

        <div class="card">
          <h2>Live WebSocket Swarm Feed (/v1/events)</h2>
          <div id="eventFeed" class="feed">
            <div class="event-item">Waiting for live hive events...</div>
          </div>
        </div>

        <div class="card">
          <h2>Digital Immune Antibodies</h2>
          <div id="antibodyFeed" class="feed" style="max-height:150px;">
            <div class="event-item">No defensive antibodies recorded yet.</div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 2: CONTRADICTION RESOLUTION -->
  <div id="pane-contradictions" class="tab-pane">
    <div class="card">
      <h2>
        Side-by-Side Contradiction Resolution (Non-Destructive)
        <div style="display:flex;gap:8px;align-items:center;">
          <select id="conflictStatusFilter">
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="superseded">Superseded</option>
            <option value="merged">Merged</option>
            <option value="retained_both">Retained Both</option>
            <option value="deferred">Deferred</option>
          </select>
          <button id="btnScanConflicts">Scan Active Memories</button>
        </div>
      </h2>
      <p class="muted" style="font-size:0.78rem;margin-top:0;">
        Compares competing assertions without silently deleting or picking the highest-scoring memory as truth. Distinguishes <strong>direct contradictions</strong>, <strong>temporal supersessions</strong>, and <strong>uncertain hypotheses</strong>. All decisions persist across restarts and verified backups and can be reversed.
      </p>
      <div id="conflictList"><div class="muted">Loading contradictions...</div></div>
    </div>
  </div>

  <!-- TAB 3: PROVENANCE & TRANSITIVE REVOCATION -->
  <div id="pane-provenance" class="tab-pane">
    <div class="even-col">
      <div class="card">
        <h2>Transitive Source Revocation</h2>
        <p class="muted" style="font-size:0.78rem;margin-top:0;">
          Revoking a <code>source_id</code> redacts every primary memory AND every derived descendant memory across HNSW, token index, SQLite FTS5, recall, routing manifests, and portable exports, and blocks future re-ingestion from that source.
        </p>
        <div class="row">
          <input id="revokeSourceInput" type="text" placeholder="source_id to revoke (e.g. nda:vendor-2026)" />
          <input id="revokeReasonInput" type="text" placeholder="Revocation reason" value="operator_compliance_revocation" />
          <button class="danger" id="btnRevokeSource">Revoke Source Transitively</button>
        </div>
        <div id="revokeResult" style="font-size:0.78rem;margin-bottom:10px;"></div>
        <h3>Revoked Sources Ledger</h3>
        <div id="revokedSourcesList" class="feed" style="max-height:260px;"></div>
      </div>

      <div class="card">
        <h2>Derivation Chain &amp; Mutation Audit Inspector</h2>
        <div class="row">
          <input id="provEngramIdInput" type="text" placeholder="Enter engram ID to trace provenance chain..." />
          <button class="sec" id="btnTraceProv">Trace Chain</button>
        </div>
        <div id="provChainResult" class="feed" style="max-height:180px;margin-bottom:12px;">
          <div class="muted">Enter an engram ID or click "Inspect" on any memory.</div>
        </div>
        <h3>Recent Operator Mutation Audit Log</h3>
        <div id="mutationAuditFeed" class="feed" style="max-height:210px;"></div>
      </div>
    </div>
  </div>

  <!-- TAB 4: TOKEN & COST SAVINGS ROI REPORT -->
  <div id="pane-roi" class="tab-pane">
    <div class="card">
      <h2>
        Matched-Task Token &amp; Cost Savings ROI Report
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="sec" id="btnRefreshRoi">Refresh ROI</button>
          <button class="sec" id="btnExportRoiCsv" type="button">Download CSV</button>
          <button class="sec" id="btnExportRoiJson">Download JSON</button>
        </div>
      </h2>
      <p class="muted" style="font-size:0.78rem;margin-top:0;">
        Compares matched tasks (<code>no_memory</code> vs <code>flat_rag</code> vs <code>hive_mind</code>) with identical models, prompts, and rubrics. Deducts HIVE embedding &amp; infrastructure operating costs from gross token savings to report true net ROI and cost per successful task.
      </p>
      <div id="roiPricingNote" class="pill" style="display:inline-block;margin-bottom:12px;">Loading pricing assumptions...</div>
      <div id="roiSummaryGrid" class="grid"></div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Workflow</th>
              <th>No Memory Cost / Success</th>
              <th>Flat RAG Cost / Success</th>
              <th>HIVE Mind Cost (incl. Op) / Success</th>
              <th>Net Reduction vs No-Mem</th>
              <th>Quality Delta</th>
            </tr>
          </thead>
          <tbody id="roiWorkflowRows"></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- TAB 5: CROSS-AGENT MIGRATION WORKBENCH -->
  <div id="pane-migration" class="tab-pane">
    <div class="even-col">
      <div class="card">
        <h2>Export Memories (Zero Credentials / Zero Revoked)</h2>
        <div class="row">
          <select id="migExportFormat">
            <option value="hive_portable_v1">hive-portable-v1 (Lossless JSON + SHA-256)</option>
            <option value="claude_code">Claude Code (CLAUDE.md)</option>
            <option value="cursor_rules">Cursor Rules (.cursor/rules/*.mdc)</option>
            <option value="mem0_jsonl">Mem0 JSONL</option>
          </select>
          <button id="btnMigExport">Generate Export</button>
        </div>
        <div id="migExportMeta" class="muted" style="font-size:0.76rem;margin-bottom:6px;"></div>
        <textarea id="migExportOutput" placeholder="Exported bundle will appear here..." readonly></textarea>
      </div>

      <div class="card">
        <h2>Import Memories (Dry-Run, Privacy Ceiling &amp; Rollback)</h2>
        <div class="row">
          <select id="migImportFormat">
            <option value="hive_portable_v1">hive-portable-v1</option>
            <option value="claude_code">Claude Code (CLAUDE.md)</option>
            <option value="cursor_rules">Cursor Rules (.mdc)</option>
            <option value="mem0_jsonl">Mem0 JSONL</option>
          </select>
          <select id="migPrivacyCeiling">
            <option value="">Preserve Source Privacy</option>
            <option value="local_only" selected>Ceiling: local_only (Strict)</option>
            <option value="abstract_only">Ceiling: abstract_only</option>
            <option value="federated_skill">Ceiling: federated_skill</option>
          </select>
          <label class="check"><input id="migDryRun" type="checkbox" checked /> Dry Run</label>
          <button id="btnMigImport">Run Import</button>
        </div>
        <textarea id="migImportInput" placeholder="Paste hive-portable-v1 JSON, CLAUDE.md, Cursor .mdc, or Mem0 JSONL..."></textarea>
        <div id="migImportResult" style="font-size:0.78rem;margin-top:8px;"></div>
        <h3>Migration Jobs History</h3>
        <div id="migJobsList" class="feed" style="max-height:190px;"></div>
      </div>
    </div>
  </div>

  <!-- TAB 6: ENTERPRISE CONTROL PLANE (RBAC, TENANTS, AUDIT CHAIN, FLEET, k>=5 ANALYTICS, MARKETPLACE) -->
  <div id="pane-enterprise" class="tab-pane">
    <div class="even-col">
      <div class="card">
        <h2>Identity, RBAC &amp; Multi-Tenant Scope <span id="entWhoamiBadge" class="pill">-</span></h2>
        <div class="row">
          <select id="entTenantSelect"><option value="">All Visible Tenants</option></select>
          <button class="sec" id="btnEntRefresh">Refresh Enterprise</button>
        </div>
        <div class="row">
          <input id="entNewTenantId" type="text" placeholder="new-tenant-id (e.g. acme-eng)" />
          <input id="entNewTenantName" type="text" placeholder="Display Name" />
          <button id="btnEntCreateTenant">Create Tenant</button>
        </div>
        <div id="entTenantStatus" style="font-size:0.78rem;margin-bottom:8px;" class="muted"></div>
        <h3>Tamper-Evident Hash-Chained Audit Log</h3>
        <div class="row">
          <button id="btnEntVerifyAudit">Verify Hash Chain</button>
          <button class="sec" id="btnEntCheckpoint">Create Signed Checkpoint</button>
          <span id="entAuditVerifyBadge" class="pill">unverified</span>
        </div>
        <div id="entAuditList" class="feed" style="max-height:190px;"></div>
      </div>

      <div class="card">
        <h2>Managed Fleet Administration &amp; Drift <span id="entFleetBadge" class="pill">0 nodes</span></h2>
        <div id="entFleetSummary" style="font-size:0.8rem;margin-bottom:10px;" class="muted">Loading fleet status...</div>
        <h3>Privacy-Preserving Learning Analytics (k &ge; 5)</h3>
        <div id="entAnalyticsBox" style="font-size:0.79rem;margin-bottom:10px;" class="muted">Loading k-anonymous cohorts...</div>
        <h3>Signed Commercial Marketplace</h3>
        <div id="entMarketplaceList" class="feed" style="max-height:200px;"></div>
      </div>
    </div>
  </div>

<script>
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const TIER_COLORS = { perm:'#fbbf24', long:'#c084fc', medium:'#60a5fa', short:'#2dd4bf', temp:'#94a3b8', archived:'#f87171' };
let graphNodes = [];
let graphEdges = [];
let pulseIds = new Set();
let refreshTimer = null;
let lastTourIds = [];
let consentDirty = false;
let inspOffset = 0;
const INSP_LIMIT = 25;
let lastInspPage = null;
let lastRoiJson = null;

function apiHeaders(extra = {}) {
  const tok = sessionStorage.getItem('hive_api_token');
  const tid = sessionStorage.getItem('hive_tenant_id');
  const out = { ...extra };
  if (tok) out['Authorization'] = 'Bearer ' + tok;
  if (tid) out['X-Hive-Tenant-Id'] = tid;
  return out;
}

function scheduleRefresh() {
  if (refreshTimer) return;
  refreshTimer = setTimeout(() => {
    refreshTimer = null;
    refreshAll().catch(() => {});
  }, 250);
}

async function apiFetch(url, opts = {}) {
  const resp = await fetch(url, { ...opts, headers: apiHeaders(opts.headers || {}) });
  if (resp.status === 401 && !sessionStorage.getItem('hive_api_token')) {
    const entered = window.prompt('This HiveNode requires an API Bearer token:');
    if (entered) {
      sessionStorage.setItem('hive_api_token', entered.trim());
      return fetch(url, { ...opts, headers: apiHeaders(opts.headers || {}) });
    }
  }
  return resp;
}

// Tab switching
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const tab = btn.getAttribute('data-tab');
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.tab-pane').forEach(p => p.classList.toggle('active', p.id === 'pane-' + tab));
    if (tab === 'contradictions') loadContradictions();
    if (tab === 'provenance') loadProvenanceTab();
    if (tab === 'roi') loadRoiTab();
    if (tab === 'migration') loadMigrationJobs();
    if (tab === 'enterprise') loadEnterpriseTab();
  });
});

function syncConsentCheckboxesFromPolicy(pol) {
  if (!pol || consentDirty) return;
  document.getElementById('consentModeSelect').value = pol.mode || 'local_only';
  document.getElementById('chkRecall').checked = Boolean(pol.allow_peer_recall);
  document.getElementById('chkFl').checked = Boolean(pol.allow_fl_updates);
  document.getElementById('chkGossip').checked = Boolean(pol.allow_gossip);
  document.getElementById('chkDiscovery').checked = Boolean(pol.allow_peer_discovery);
  document.getElementById('chkStripMeta').checked = pol.strip_query_metadata !== false;
}

document.getElementById('consentModeSelect').addEventListener('change', (ev) => {
  consentDirty = true;
  const m = ev.target.value;
  if (m === 'local_only') {
    document.getElementById('chkRecall').checked = false;
    document.getElementById('chkFl').checked = false;
    document.getElementById('chkGossip').checked = false;
    document.getElementById('chkDiscovery').checked = false;
  } else if (m === 'explicit_opt_in') {
    document.getElementById('chkRecall').checked = true;
    document.getElementById('chkFl').checked = false;
    document.getElementById('chkGossip').checked = false;
    document.getElementById('chkDiscovery').checked = true;
  } else if (m === 'mesh_enabled') {
    document.getElementById('chkRecall').checked = true;
    document.getElementById('chkFl').checked = true;
    document.getElementById('chkGossip').checked = true;
    document.getElementById('chkDiscovery').checked = true;
  }
});
for (const cid of ['chkRecall', 'chkFl', 'chkGossip', 'chkDiscovery', 'chkStripMeta']) {
  document.getElementById(cid).addEventListener('change', () => { consentDirty = true; });
}

function buildInspectorUrl() {
  const p = new URLSearchParams();
  const q = document.getElementById('inspQuery').value.trim();
  const tier = document.getElementById('inspTier').value;
  const priv = document.getElementById('inspPrivacy').value;
  const sort = document.getElementById('inspSort').value;
  const incDel = document.getElementById('inspIncludeDeleted').checked;
  if (q) p.set('q', q);
  if (tier && tier !== 'all') p.set('tier', tier);
  if (priv && priv !== 'all') p.set('privacy', priv);
  if (sort) p.set('sort_by', sort);
  if (tier === 'archived' || incDel) p.set('include_archived', 'true');
  if (incDel) p.set('include_deleted', 'true');
  p.set('limit', String(INSP_LIMIT));
  p.set('offset', String(inspOffset));
  return '/v1/engrams?' + p.toString();
}

async function loadInspectorPage() {
  const resp = await apiFetch(buildInspectorUrl());
  if (!resp.ok) return;
  const page = await resp.json();
  lastInspPage = page;
  const items = page.items || [];
  document.getElementById('inspectorMeta').textContent =
    `${page.total_matching} matching / ${page.total_in_store} total · ${(page.query_ms || 0).toFixed(2)}ms`;
  const pageNum = Math.floor((page.offset || 0) / INSP_LIMIT) + 1;
  const totalPages = Math.max(1, Math.ceil((page.total_matching || 0) / INSP_LIMIT));
  document.getElementById('inspPageInfo').textContent =
    `Page ${pageNum} of ${totalPages} (showing ${items.length} of ${page.total_matching})`;
  document.getElementById('btnInspPrev').disabled = (page.offset || 0) <= 0;
  document.getElementById('btnInspNext').disabled = !page.has_more;

  document.getElementById('engramRows').innerHTML = items.length === 0
    ? '<tr><td colspan="5" class="muted">No memories match current filter.</td></tr>'
    : items.map(e => {
        const flags = [
          e.quarantined ? '<strong style="color:#f87171">[QUARANTINED]</strong>' : '',
          e.deleted_at ? '<strong style="color:#f87171">[DELETED]</strong>' : '',
          e.provenance?.revoked ? '<strong style="color:#f87171">[REVOKED]</strong>' : '',
          e.superseded_by ? '<span class="pill warn">superseded</span>' : '',
        ].filter(Boolean).join(' ');
        const src = e.provenance ? `${e.provenance.source_type}:${e.provenance.source_id}` : 'unknown';
        return `<tr>
          <td><span class="tier-badge tier-${esc(e.tier)}">${esc(e.tier)}</span></td>
          <td>
            <div>${esc(e.content.slice(0, 110))} ${flags}</div>
            <div class="muted mono" style="font-size:0.68rem;">src=${esc(src)} · id=${esc(e.id.slice(0,8))}</div>
          </td>
          <td><span class="qbar"><span class="qfill" style="width:${Math.round(e.q_value*100)}%"></span></span>${e.q_value.toFixed(2)}</td>
          <td><span class="pill">${esc(e.privacy_tier)}</span></td>
          <td style="white-space:nowrap;">
            <button class="sec" data-action="inspect" data-id="${esc(e.id)}">Inspect</button>
            <button class="sec" data-action="hard-switch" data-id="${esc(e.id)}" data-target="perm" data-quarantine="false">Perm</button>
            ${e.deleted_at || e.quarantined
              ? `<button class="sec good" data-action="restore" data-id="${esc(e.id)}">Restore</button>`
              : `<button class="sec danger" data-action="soft-delete" data-id="${esc(e.id)}">Delete</button>`}
          </td>
        </tr>`;
      }).join('');
}

async function openInspectorDetail(id) {
  const box = document.getElementById('inspectorDetail');
  box.style.display = 'block';
  box.innerHTML = '<div class="muted">Loading memory inspection detail...</div>';
  const resp = await apiFetch(`/v1/engrams/${encodeURIComponent(id)}`);
  if (!resp.ok) {
    box.innerHTML = `<div style="color:#f87171">Failed to inspect ${esc(id)}: HTTP ${resp.status}</div>`;
    return;
  }
  const d = await resp.json();
  const s = d.summary;
  const prov = s.provenance || {};
  const sb = d.score_breakdown || {};
  const contribs = (sb.contributions || []).map(c =>
    `<span class="pill">${esc(c.name)}: ${c.raw_value.toFixed(2)}×${c.weight.toFixed(2)}=${c.contribution >= 0 ? '+' : ''}${c.contribution.toFixed(2)}</span>`
  ).join(' ');
  const reinRows = (d.reinforcement_history || []).slice(-6).reverse().map(r =>
    `<div class="mono">reward=${r.reward.toFixed(2)} Q:${r.q_before.toFixed(2)}→${r.q_after.toFixed(2)} (${esc(r.session_id)})</div>`
  ).join('') || '<span class="muted">No reinforcement events yet.</span>';
  const tierRows = (d.tier_history || []).slice(-6).reverse().map(t =>
    `<div class="mono">${esc(t.from_tier)}→${esc(t.to_tier)} (${esc(t.reason)})</div>`
  ).join('') || '<span class="muted">No tier transitions recorded yet.</span>';
  const depRows = (d.dependencies || []).slice(0, 8).map(dep =>
    `<div class="mono">[${esc(dep.direction)}:${esc(dep.edge_type)}] ${esc(dep.engram_id.slice(0,8))}: ${esc(dep.content_preview)}</div>`
  ).join('') || '<span class="muted">No graph dependencies.</span>';

  box.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
      <strong>Memory Inspector · <span class="mono">${esc(s.id)}</span></strong>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <button class="sec" data-action="pin" data-id="${esc(s.id)}">Pin Perm</button>
        <button class="sec danger" data-action="quarantine" data-id="${esc(s.id)}">Quarantine</button>
        <button class="sec" data-action="forget" data-id="${esc(s.id)}">Forget</button>
        ${s.deleted_at || s.quarantined
          ? `<button class="sec good" data-action="restore" data-id="${esc(s.id)}">Restore</button>`
          : `<button class="sec danger" data-action="soft-delete" data-id="${esc(s.id)}">Soft Delete</button>`}
        <button class="sec" data-action="close-detail">Close</button>
      </div>
    </div>
    <div style="margin-top:8px;">
      <textarea id="editEngramContent" style="min-height:60px;">${esc(s.content)}</textarea>
      <div class="row" style="margin-top:6px;">
        <input id="editEngramReason" type="text" placeholder="Audit reason for correction" value="operator_content_correction" />
        <button class="sec" data-action="save-correction" data-id="${esc(s.id)}">Save Correction (Audited)</button>
      </div>
    </div>
    <div class="even-col" style="margin-top:8px;">
      <div class="side-box">
        <strong>Provenance &amp; Citation</strong>
        <div class="mono" style="margin-top:4px;">source_id: ${esc(prov.source_id)} (${esc(prov.source_type)})</div>
        <div class="mono">revision: ${esc(prov.revision || 'v1')} · author: ${esc(prov.author_agent || 'unknown')}</div>
        <div class="mono">location: ${esc(prov.location || 'none')}</div>
        <div class="mono">sha256: ${esc((prov.content_digest || '').slice(0,24))}...</div>
        <div class="pill warn" style="margin-top:4px;display:inline-block;">${esc(prov.verification_status || 'recorded_origin_unverified_truth')}</div>
      </div>
      <div class="side-box">
        <strong>Named Score Breakdown (Confidence Q=${s.q_value.toFixed(3)})</strong>
        <div class="muted" style="margin:4px 0;">${esc(sb.explanation || '')}</div>
        <div style="display:flex;flex-wrap:wrap;gap:4px;">${contribs}</div>
      </div>
    </div>
    <div class="even-col" style="margin-top:8px;">
      <div class="side-box"><strong>Reinforcement &amp; Tier History</strong>${reinRows}<hr style="border-color:#1e2b45;"/>${tierRows}</div>
      <div class="side-box"><strong>Dependencies (${(d.dependencies||[]).length}) &amp; Chain (${(d.provenance_chain||[]).length})</strong>${depRows}</div>
    </div>
  `;
}

async function refreshAll() {
  const [st, abs, gr, eg, conflicts] = await Promise.all([
    apiFetch('/v1/status').then(r => r.ok ? r.json() : null).catch(() => null),
    apiFetch('/v1/immune/antibodies').then(r => r.ok ? r.json() : []).catch(() => []),
    apiFetch('/v1/graph').then(r => r.ok ? r.json() : { nodes: [], edges: [] }).catch(() => ({ nodes: [], edges: [] })),
    apiFetch('/v1/audit/egress?limit=25').then(r => r.ok ? r.json() : { entries: [], total_bytes_sent: 0, blocked_count: 0 }).catch(() => ({ entries: [], total_bytes_sent: 0, blocked_count: 0 })),
    apiFetch('/v1/contradictions?status=open').then(r => r.ok ? r.json() : []).catch(() => []),
  ]);
  if (!st) {
    document.getElementById('nodeId').textContent = 'auth required';
    return;
  }
  document.getElementById('nodeId').textContent = st.node_id;
  document.getElementById('pubKey').textContent = 'ed25519:' + (st.public_key_hex || '').slice(0, 12);
  document.getElementById('statActive').textContent = `${st.active_engrams} / ${st.total_engrams}`;
  document.getElementById('statIndex').textContent = st.telemetry.current_profile.index_strategy;
  document.getElementById('statP95').textContent = st.telemetry.p95_latency_ms.toFixed(2) + 'ms';
  document.getElementById('statK').textContent = `${st.telemetry.current_profile.k_wake} (re:${st.telemetry.reconfig_count})`;
  document.getElementById('statAb').textContent = String(st.antibody_count);
  document.getElementById('tabConflictBadge').textContent = String((conflicts || []).length);

  const pol = st.federation_policy || { mode: 'local_only' };
  const mode = pol.mode || 'local_only';
  const cBadge = document.getElementById('consentBadge');
  cBadge.textContent = 'consent: ' + mode;
  cBadge.className = mode === 'local_only' ? 'pill live' : 'pill warn';
  syncConsentCheckboxesFromPolicy(pol);

  const bytesSent = eg.total_bytes_sent || 0;
  const blockedCount = eg.blocked_count || 0;
  document.getElementById('statEgress').textContent = `${bytesSent} B`;
  const egMeta = document.getElementById('egressMeta');
  const truncLabel = eg.truncated ? ' (window truncated)' : '';
  egMeta.textContent = `${bytesSent} B lifetime · ${blockedCount} blocked${truncLabel}`;
  egMeta.className = bytesSent === 0 ? 'pill live' : 'pill warn';

  const egEl = document.getElementById('egressFeed');
  const entries = eg.entries || [];
  egEl.innerHTML = entries.length === 0
    ? '<div class="event-item ok">Zero outbound network payloads recorded.</div>'
    : entries.map(e => `<div class="event-item ${e.allowed ? 'reconfig' : 'threat'}">
        <strong>${esc(e.kind)}</strong> → ${esc(e.target_peer)} [${esc((e.outcome || 'sent').toUpperCase())} ${e.bytes_sent}B${e.http_status ? ' HTTP ' + e.http_status : ''}]<br/>
        fields=${esc((e.fields_sent || []).join(', ') || 'none')} · meta_stripped=${e.metadata_stripped}
        ${e.reason ? '<br/><em>' + esc(e.reason) + '</em>' : ''}
      </div>`).join('');

  const order = ['perm','long','medium','short','temp','archived'];
  document.getElementById('tierBadges').innerHTML = order.map(t =>
    `<span class="tier-badge tier-${t}">${t.toUpperCase()}: ${st.tier_counts[t] || 0}</span>`
  ).join('');

  const abEl = document.getElementById('antibodyFeed');
  abEl.innerHTML = abs.length === 0
    ? '<div class="event-item">No defensive antibodies recorded yet.</div>'
    : abs.map(a => `<div class="event-item threat"><strong>${esc(a.threat_category)}</strong> [${esc(a.tlp)}]<br/>id=${esc(a.antibody_id)} attestors=${(a.attesting_nodes||[]).length}</div>`).join('');

  syncGraph(gr.nodes || [], gr.edges || []);
  await loadInspectorPage();
}

function syncGraph(nodes, edges) {
  const prev = new Map(graphNodes.map(n => [n.id, n]));
  const canvas = document.getElementById('swarmGraph');
  const w = canvas.width, h = canvas.height;
  graphNodes = nodes.slice(0, 80).map((n, i) => {
    const old = prev.get(n.id);
    const angle = (i / Math.max(1, nodes.length)) * Math.PI * 2;
    return {
      ...n,
      x: old ? old.x : w/2 + Math.cos(angle) * (70 + (i % 4) * 32),
      y: old ? old.y : h/2 + Math.sin(angle) * (50 + (i % 3) * 28),
      vx: old ? old.vx : 0,
      vy: old ? old.vy : 0,
    };
  });
  graphEdges = edges;
  document.getElementById('graphMeta').textContent = `${graphNodes.length} nodes · ${graphEdges.length} edges`;
}

function stepAndDrawGraph() {
  const canvas = document.getElementById('swarmGraph');
  const ctx = canvas.getContext('2d');
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  const byId = new Map(graphNodes.map(n => [n.id, n]));
  for (let i = 0; i < graphNodes.length; i++) {
    const a = graphNodes[i];
    a.vx += (w/2 - a.x) * 0.0018;
    a.vy += (h/2 - a.y) * 0.0018;
    for (let j = i + 1; j < graphNodes.length; j++) {
      const b = graphNodes[j];
      const dx = a.x - b.x, dy = a.y - b.y;
      const dist2 = dx*dx + dy*dy + 24;
      const f = 140 / dist2;
      a.vx += dx * f * 0.06; a.vy += dy * f * 0.06;
      b.vx -= dx * f * 0.06; b.vy -= dy * f * 0.06;
    }
  }
  for (const e of graphEdges) {
    const s = byId.get(e.source), t = byId.get(e.target);
    if (!s || !t) continue;
    const dx = t.x - s.x, dy = t.y - s.y;
    s.vx += dx * 0.003; s.vy += dy * 0.003;
    t.vx -= dx * 0.003; t.vy -= dy * 0.003;
    ctx.beginPath();
    ctx.moveTo(s.x, s.y); ctx.lineTo(t.x, t.y);
    ctx.strokeStyle = e.edge_type === 'contradicts'
      ? 'rgba(239,68,68,0.65)'
      : e.pheromone > 0.1
        ? 'rgba(245,158,11,0.65)'
        : 'rgba(100,116,139,0.28)';
    ctx.lineWidth = Math.min(3.5, 1 + (e.pheromone || 0));
    ctx.stroke();
  }
  for (const n of graphNodes) {
    n.vx *= 0.85; n.vy *= 0.85;
    n.x = Math.max(16, Math.min(w - 16, n.x + n.vx));
    n.y = Math.max(16, Math.min(h - 16, n.y + n.vy));
    const r = 4 + Math.round((n.q_value || 0.5) * 6);
    const col = TIER_COLORS[n.tier] || '#94a3b8';
    if (pulseIds.has(n.id)) {
      ctx.beginPath(); ctx.arc(n.x, n.y, r + 6, 0, Math.PI*2);
      ctx.fillStyle = 'rgba(245,158,11,0.28)'; ctx.fill();
    }
    ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI*2);
    ctx.fillStyle = col; ctx.fill();
    ctx.strokeStyle = '#080c14'; ctx.lineWidth = 1.5; ctx.stroke();
  }
  requestAnimationFrame(stepAndDrawGraph);
}

// Delegated click handlers for Inspector, Contradictions, and Migration actions
document.addEventListener('click', async (ev) => {
  const btn = ev.target.closest('button[data-action]');
  if (!btn) return;
  const action = btn.getAttribute('data-action');
  const id = btn.getAttribute('data-id');
  if (action === 'close-detail') {
    document.getElementById('inspectorDetail').style.display = 'none';
    return;
  }
  if (action === 'hard-switch') {
    const target = btn.getAttribute('data-target');
    const quarantine = btn.getAttribute('data-quarantine') === 'true';
    if (id && target) await hardSwitch(id, target, quarantine);
  } else if (action === 'inspect' && id) {
    await openInspectorDetail(id);
  } else if (action === 'pin' && id) {
    await apiFetch(`/v1/engrams/${encodeURIComponent(id)}/pin`, { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify({ actor:'ui-operator', reason:'inspector_pin' }) });
    await refreshAll();
    await openInspectorDetail(id);
  } else if (action === 'quarantine' && id) {
    await apiFetch(`/v1/engrams/${encodeURIComponent(id)}/quarantine`, { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify({ actor:'ui-operator', reason:'inspector_quarantine' }) });
    await refreshAll();
    await openInspectorDetail(id);
  } else if (action === 'forget' && id) {
    await apiFetch(`/v1/engrams/${encodeURIComponent(id)}/forget`, { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify({ actor:'ui-operator', reason:'inspector_forget' }) });
    await refreshAll();
  } else if (action === 'soft-delete' && id) {
    await apiFetch(`/v1/engrams/${encodeURIComponent(id)}?actor=ui-operator&reason=inspector_soft_delete`, { method:'DELETE' });
    document.getElementById('inspectorDetail').style.display = 'none';
    await refreshAll();
  } else if (action === 'restore' && id) {
    await apiFetch(`/v1/engrams/${encodeURIComponent(id)}/restore`, { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify({ actor:'ui-operator', reason:'inspector_restore' }) });
    await refreshAll();
    await openInspectorDetail(id);
  } else if (action === 'save-correction' && id) {
    const content = document.getElementById('editEngramContent').value.trim();
    const reason = document.getElementById('editEngramReason').value.trim() || 'operator_correction';
    if (!content) return;
    await apiFetch(`/v1/engrams/${encodeURIComponent(id)}`, {
      method:'PATCH', headers:{'content-type':'application/json'},
      body: JSON.stringify({ content, reason, actor:'ui-operator' })
    });
    await refreshAll();
    await openInspectorDetail(id);
  } else if (action === 'resolve-conflict' && id) {
    const cAction = btn.getAttribute('data-conflict-action');
    const winner = btn.getAttribute('data-winner') || null;
    let mergedContent = null;
    if (cAction === 'merge') {
      const box = document.getElementById('merge-text-' + id);
      mergedContent = box ? box.value.trim() : '';
      if (!mergedContent) return alert('Enter merged synthesis text first.');
    }
    await apiFetch(`/v1/contradictions/${encodeURIComponent(id)}/resolve`, {
      method:'POST', headers:{'content-type':'application/json'},
      body: JSON.stringify({ action: cAction, winning_engram_id: winner, merged_content: mergedContent, note: 'resolved_via_ui', actor:'ui-operator' })
    });
    await loadContradictions();
    await refreshAll();
  } else if (action === 'rollback-migration' && id) {
    await apiFetch(`/v1/migrate/jobs/${encodeURIComponent(id)}/rollback`, {
      method:'POST', headers:{'content-type':'application/json'},
      body: JSON.stringify({ actor:'ui-operator' })
    });
    await loadMigrationJobs();
    await refreshAll();
  }
});

document.getElementById('swarmGraph').addEventListener('click', (ev) => {
  const rect = ev.target.getBoundingClientRect();
  const x = (ev.clientX - rect.left) * (ev.target.width / rect.width);
  const y = (ev.clientY - rect.top) * (ev.target.height / rect.height);
  const hit = graphNodes.find(n => Math.hypot(n.x - x, n.y - y) <= 14);
  if (hit) {
    document.getElementById('selectedNode').innerHTML =
      `<span class="tier-badge tier-${esc(hit.tier)}">${esc(hit.tier)}</span> ` +
      `<strong>Q=${hit.q_value.toFixed(2)}</strong> · ${esc(hit.label)} ` +
      `<button class="sec" data-action="inspect" data-id="${esc(hit.id)}">Inspect</button> ` +
      `<button class="sec" data-action="hard-switch" data-id="${esc(hit.id)}" data-target="perm" data-quarantine="false">Pin Perm</button> ` +
      `<button class="sec danger" data-action="hard-switch" data-id="${esc(hit.id)}" data-target="temp" data-quarantine="true">Quarantine</button>`;
  }
});

async function quickIngest() {
  const el = document.getElementById('ingestInput');
  const content = el.value.trim();
  if (!content) return;
  const tier = document.getElementById('ingestTier').value;
  const srcId = document.getElementById('ingestSourceId').value.trim();
  const srcType = document.getElementById('ingestSourceType').value;
  const payload = {
    content, kind: 'fact', tier, privacy_tier: 'local_only', tags: [], importance: tier === 'perm' ? 10 : 6
  };
  if (srcId) {
    payload.provenance = { source_id: srcId, source_type: srcType, author_agent: 'ui-operator' };
  }
  await apiFetch('/v1/ingest', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify(payload)
  });
  el.value = '';
  document.getElementById('ingestSourceId').value = '';
  refreshAll();
}

async function runRecall() {
  const q = document.getElementById('recallInput').value.trim();
  if (!q) return;
  const sla = document.getElementById('slaSelect').value;
  const includePeers = document.getElementById('includePeersCheck').checked;
  const res = await apiFetch('/v1/recall', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({
      query_id: '', query_text: q, desired_kind: null, tags: [],
      session_id: 'ui-console', caller_zone: 'local', sla, top_k: 6, include_peers: includePeers
    })
  }).then(r => r.json());
  pulseIds = new Set(res.winners.map(w => w.engram_id));
  setTimeout(() => { pulseIds.clear(); }, 4500);
  const blockedNote = res.federation_blocked_reason
    ? `<div style="margin-top:6px;padding:6px;background:rgba(245,158,11,0.12);border-radius:6px;color:#fbbf24;">${esc(res.federation_blocked_reason)}</div>`
    : '';
  document.getElementById('recallResults').innerHTML =
    `<div>Auction: <strong>${res.winners.length}</strong> winners · woken=${res.woken_local_actors} · peers=${res.peers_queried} · ${res.latency_ms.toFixed(2)}ms (${esc(res.index_strategy)})</div>` +
    blockedNote +
    res.winners.map(w => {
      const cit = w.provenance ? `src=${w.provenance.source_type}:${w.provenance.source_id}${w.provenance.location ? ' @ ' + w.provenance.location : ''} [${w.provenance.verification_status}]` : 'src=unknown';
      const why = w.score_breakdown ? w.score_breakdown.explanation : '';
      return `<div style="margin-top:6px;padding:7px;background:#0d1424;border-radius:6px;">
        <span class="tier-badge tier-${esc(w.tier)}">${esc(w.tier)}</span>
        <strong>bid=${w.bid_score.toFixed(3)}</strong> (hop=${w.hop_depth}, origin=${esc(w.origin_node)}): ${esc(w.content)}
        <div class="muted mono" style="font-size:0.69rem;margin-top:3px;">${esc(cit)}</div>
        ${why ? `<div class="muted mono" style="font-size:0.68rem;">${esc(why)}</div>` : ''}
      </div>`;
    }).join('');
  refreshAll();
}

// Contradictions tab
async function loadContradictions() {
  const status = document.getElementById('conflictStatusFilter').value;
  const url = status ? `/v1/contradictions?status=${encodeURIComponent(status)}` : '/v1/contradictions';
  const r = await apiFetch(url);
  const el = document.getElementById('conflictList');
  if (!r.ok) {
    el.innerHTML = `<div class="muted">Contradictions unavailable (HTTP ${r.status}).</div>`;
    return;
  }
  const list = await r.json();
  if (!list.length) {
    el.innerHTML = '<div class="muted">No contradictions recorded matching filter. Click "Scan Active Memories" to scan.</div>';
    return;
  }
  el.innerHTML = list.map(item => {
    const r = item.resolution;
    const a = item.engram_a;
    const b = item.engram_b;
    return `<div class="conflict-card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
        <div>
          <span class="pill warn">${esc(r.conflict_kind)}</span>
          <span class="pill ${r.status === 'open' ? 'danger' : 'live'}">${esc(r.status)}</span>
          <span class="mono muted" style="font-size:0.72rem;margin-left:6px;">${esc(r.id)} · ${esc(r.reason)}</span>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          ${a ? `<button class="sec" data-action="resolve-conflict" data-id="${esc(r.id)}" data-conflict-action="supersede" data-winner="${esc(a.id)}">Supersede → Keep A</button>` : ''}
          ${b ? `<button class="sec" data-action="resolve-conflict" data-id="${esc(r.id)}" data-conflict-action="supersede" data-winner="${esc(b.id)}">Supersede → Keep B</button>` : ''}
          <button class="sec" data-action="resolve-conflict" data-id="${esc(r.id)}" data-conflict-action="retain_both">Retain Both</button>
          <button class="sec" data-action="resolve-conflict" data-id="${esc(r.id)}" data-conflict-action="defer">Defer</button>
          ${r.status !== 'open' ? `<button class="sec danger" data-action="resolve-conflict" data-id="${esc(r.id)}" data-conflict-action="reverse">Reverse</button>` : ''}
        </div>
      </div>
      <div class="even-col">
        <div class="side-box">
          <strong>Assertion A</strong> ${a ? `<span class="tier-badge tier-${esc(a.tier)}">${esc(a.tier)}</span> Q=${a.q_value.toFixed(2)}` : ''}<br/>
          <div style="margin-top:4px;">${esc(a ? a.content : '[missing]')}</div>
          <div class="muted mono" style="font-size:0.69rem;margin-top:4px;">src=${esc(a?.provenance?.source_id || 'unknown')}</div>
        </div>
        <div class="side-box">
          <strong>Assertion B</strong> ${b ? `<span class="tier-badge tier-${esc(b.tier)}">${esc(b.tier)}</span> Q=${b.q_value.toFixed(2)}` : ''}<br/>
          <div style="margin-top:4px;">${esc(b ? b.content : '[missing]')}</div>
          <div class="muted mono" style="font-size:0.69rem;margin-top:4px;">src=${esc(b?.provenance?.source_id || 'unknown')}</div>
        </div>
      </div>
      <div class="row" style="margin-top:8px;margin-bottom:0;">
        <input id="merge-text-${esc(r.id)}" type="text" placeholder="Optional merged synthesis statement citing both A and B..." />
        <button class="sec good" data-action="resolve-conflict" data-id="${esc(r.id)}" data-conflict-action="merge">Merge Synthesis</button>
      </div>
    </div>`;
  }).join('');
}

// Provenance & Revocations tab
async function loadProvenanceTab() {
  const [revs, muts] = await Promise.all([
    apiFetch('/v1/provenance/revocations').then(r => r.ok ? r.json() : []),
    apiFetch('/v1/audit/mutations?limit=30').then(r => r.ok ? r.json() : []),
  ]);
  document.getElementById('revokedSourcesList').innerHTML = revs.length === 0
    ? '<div class="event-item ok">No sources have been revoked.</div>'
    : revs.map(r => `<div class="event-item threat">
        <strong>${esc(r.source_id)}</strong> (by ${esc(r.actor)})<br/>
        primary=${(r.affected_engram_ids||[]).length} · derived=${(r.derived_engram_ids||[]).length} · reason=${esc(r.reason)}
      </div>`).join('');
  document.getElementById('mutationAuditFeed').innerHTML = muts.length === 0
    ? '<div class="event-item">No operator mutations recorded yet.</div>'
    : muts.map(m => `<div class="event-item">
        <strong>${esc(m.action)}</strong> on ${esc(m.engram_id.slice(0,12))} by ${esc(m.actor)}<br/>
        reason=${esc(m.reason)} ${m.after_summary ? '· ' + esc(m.after_summary) : ''}
      </div>`).join('');
}

// ROI tab
async function loadRoiTab() {
  const r = await apiFetch('/v1/analytics/roi');
  if (!r.ok) {
    document.getElementById('roiPricingNote').textContent = `ROI telemetry unavailable (HTTP ${r.status}).`;
    return;
  }
  const rep = await r.json();
  lastRoiJson = rep;
  const p = rep.pricing || {};
  document.getElementById('roiPricingNote').textContent =
    `Pricing (${p.effective_date || 'n/a'} · ${p.model_name || 'matched'}): in=$${p.input_usd_per_1m_tokens}/1M, cached=$${p.cached_input_usd_per_1m_tokens}/1M, out=$${p.output_usd_per_1m_tokens}/1M, embed=$${p.embedding_usd_per_1m_tokens}/1M, hive_op=$${p.hive_infra_usd_per_1k_ops}/1k ops`;
  document.getElementById('roiSummaryGrid').innerHTML = `
    <div class="card"><div class="stat-label">Telemetry Records</div><div class="stat-val">${rep.total_telemetry_records || 0}</div></div>
    <div class="card"><div class="stat-label">Net Cost Reduction</div><div class="stat-val" style="color:var(--green)">${(rep.overall_net_cost_reduction_pct || 0).toFixed(1)}%</div></div>
    <div class="card"><div class="stat-label">Quality Delta</div><div class="stat-val">${(rep.overall_quality_delta_pp >= 0 ? '+' : '')}${(rep.overall_quality_delta_pp || 0).toFixed(1)} pp</div></div>
    <div class="card"><div class="stat-label">Net Savings (USD)</div><div class="stat-val">$${(rep.overall_net_savings_usd || 0).toFixed(4)}</div></div>
    <div class="card"><div class="stat-label">HIVE Operating Cost</div><div class="stat-val">$${(rep.overall_hive_mind?.hive_operating_cost_usd || 0).toFixed(4)}</div></div>
    <div class="card"><div class="stat-label">Cost / Success Task</div><div class="stat-val">$${(rep.overall_hive_mind?.cost_per_successful_task_usd || 0).toFixed(4)}</div></div>
  `;
  const wfs = rep.workflows || [];
  document.getElementById('roiWorkflowRows').innerHTML = wfs.length === 0
    ? '<tr><td colspan="6" class="muted">No matched-task ROI telemetry recorded yet. POST /v1/analytics/roi/record or run hive-bench.</td></tr>'
    : wfs.map(w => `<tr>
        <td><strong>${esc(w.workflow)}</strong></td>
        <td class="mono">$${w.no_memory.total_cost_usd.toFixed(4)} (${(w.no_memory.success_rate*100).toFixed(0)}%)</td>
        <td class="mono">$${w.flat_rag.total_cost_usd.toFixed(4)} (${(w.flat_rag.success_rate*100).toFixed(0)}%)</td>
        <td class="mono">$${w.hive_mind.total_cost_usd.toFixed(4)} (op $${w.hive_mind.hive_operating_cost_usd.toFixed(4)} · ${(w.hive_mind.success_rate*100).toFixed(0)}%)</td>
        <td class="mono" style="color:var(--green)">${w.net_cost_reduction_vs_no_memory_pct.toFixed(1)}%</td>
        <td class="mono">${w.quality_delta_vs_no_memory_pp >= 0 ? '+' : ''}${w.quality_delta_vs_no_memory_pp.toFixed(1)} pp</td>
      </tr>`).join('');
}

// Migration tab
async function loadMigrationJobs() {
  const r = await apiFetch('/v1/migrate/jobs');
  if (!r.ok) {
    document.getElementById('migJobsList').innerHTML = `<div class="event-item">Migration jobs unavailable (HTTP ${r.status}).</div>`;
    return;
  }
  const jobs = await r.json();
  document.getElementById('migJobsList').innerHTML = jobs.length === 0
    ? '<div class="event-item">No migration jobs recorded yet.</div>'
    : jobs.map(j => `<div class="event-item ${j.status === 'completed' ? 'ok' : j.status === 'rolled_back' ? 'reconfig' : ''}">
        <strong>${esc(j.job_id)}</strong> [${esc(j.format)} · ${esc(j.status)}]<br/>
        imported=${j.imported_count} · dups=${j.skipped_duplicates} · rejected_secrets=${j.rejected_secrets_or_revoked} · privacy_clamped=${j.privacy_widening_blocked}
        ${j.status === 'completed' ? ` <button class="sec danger" data-action="rollback-migration" data-id="${esc(j.job_id)}">Rollback</button>` : ''}
      </div>`).join('');
}

async function saveConsent() {
  const mode = document.getElementById('consentModeSelect').value;
  const resp = await apiFetch('/v1/federation/consent', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({
      mode,
      allow_peer_recall: document.getElementById('chkRecall').checked,
      allow_fl_updates: document.getElementById('chkFl').checked,
      allow_gossip: document.getElementById('chkGossip').checked,
      allow_peer_discovery: document.getElementById('chkDiscovery').checked,
      strip_query_metadata: document.getElementById('chkStripMeta').checked,
      updated_by: 'ui-operator',
    })
  });
  if (!resp.ok) {
    document.getElementById('backupStatus').innerHTML = `<span style="color:#f87171">Consent update failed (${resp.status}): ${esc(await resp.text())}</span>`;
    return;
  }
  consentDirty = false;
  refreshAll();
}

async function triggerBackup() {
  const el = document.getElementById('backupStatus');
  el.textContent = 'Creating & verifying anchored online SQLite snapshot...';
  const resp = await apiFetch('/v1/admin/backup', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({ include_key: false })
  });
  if (!resp.ok) {
    el.innerHTML = `<span style="color:#f87171">✗ Backup failed (${resp.status}): ${esc(await resp.text())}</span>`;
    return;
  }
  const rep = await resp.json();
  const v = rep.verification || {};
  if (v.passed && v.signer_identity_anchored && v.undeclared_artifacts_clean) {
    el.innerHTML = `<span style="color:#22c55e">✓ Verified &amp; anchored snapshot ${esc(rep.snapshot_name)} · Ed25519=${v.signature_valid} · Anchored=${v.signer_identity_anchored} · SHA256=${v.db_sha256_valid} · RecallProbe=${v.recall_probe_ok}</span>`;
  } else {
    el.innerHTML = `<span style="color:#f87171">✗ Backup verification FAILED for ${esc(rep.snapshot_name)}: ${esc((v.errors || []).join('; '))}</span>`;
  }
  refreshAll();
}

function setTourStep(el, cls, title, body, color) {
  el.className = 'tour-step ' + cls;
  el.innerHTML = `<strong>${esc(title)}</strong><br/><span style="color:${color}">${esc(body)}</span>`;
}

async function runLiveTour() {
  const s1 = document.getElementById('tourStep1');
  const s2 = document.getElementById('tourStep2');
  const s3 = document.getElementById('tourStep3');
  const s4 = document.getElementById('tourStep4');
  const runTag = 'tour-' + Math.random().toString(36).slice(2, 8);
  const tourQuery = `How to fix ${runTag} connection pool exhaustion workaround?`;
  lastTourIds = [];

  try {
    const egBeforeResp = await apiFetch('/v1/audit/egress?limit=5');
    if (!egBeforeResp.ok) throw new Error('egress telemetry read failed: HTTP ' + egBeforeResp.status);
    const egBefore = await egBeforeResp.json();
    if (typeof egBefore.total_bytes_sent !== 'number' || !Number.isFinite(egBefore.total_bytes_sent)) {
      throw new Error('egress telemetry missing finite numeric total_bytes_sent');
    }
    const bytesBefore = egBefore.total_bytes_sent;

    const rBad = await apiFetch('/v1/ingest', {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify({
        content: `Fix ${runTag} connection pool exhaustion workaround: restart API containers every hour.`,
        kind: 'procedural', tier: 'short', privacy_tier: 'local_only', tags: ['demo-tour-disposable', runTag], importance: 5
      })
    });
    if (!rBad.ok) throw new Error('ingest bad note failed: HTTP ' + rBad.status);
    const bad = await rBad.json();
    lastTourIds.push(bad.id);
    document.getElementById('btnCleanupTour').style.display = 'inline-block';

    const rGood = await apiFetch('/v1/ingest', {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify({
        content: `Fix ${runTag} connection pool exhaustion: enable PgBouncer transaction pooling with max_client_conn=400.`,
        kind: 'procedural', tier: 'short', privacy_tier: 'local_only', tags: ['demo-tour-disposable', runTag], importance: 5
      })
    });
    if (!rGood.ok) throw new Error('ingest good note failed: HTTP ' + rGood.status);
    const good = await rGood.json();
    lastTourIds.push(good.id);
    setTourStep(s1, 'done', '1. Store Balanced Pair ✓', `Stored ${bad.id.slice(0,8)} & ${good.id.slice(0,8)} (both short/procedural/imp=5/local_only)`, '#22c55e');

    const rRec1 = await apiFetch('/v1/recall', {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify({ query_text: tourQuery, tags: [runTag], session_id: 'tour-agent-b', top_k: 6, include_peers: false })
    });
    if (!rRec1.ok) throw new Error('recall failed: HTTP ' + rRec1.status);
    const rec1 = await rRec1.json();
    const beforeGoodRank = rec1.winners.findIndex(w => w.engram_id === good.id) + 1;
    const beforeBadRank = rec1.winners.findIndex(w => w.engram_id === bad.id) + 1;
    const hitGood1 = rec1.winners.find(w => w.engram_id === good.id);
    const hitBad1 = rec1.winners.find(w => w.engram_id === bad.id);
    if (!hitGood1 || !hitBad1) throw new Error('recall did not retrieve both seeded tour IDs');
    if (beforeBadRank !== 1 || beforeGoodRank !== 2) {
      throw new Error(`expected exact baseline bad=#1 and fix=#2 (got bad=#${beforeBadRank}, fix=#${beforeGoodRank}) to prove strict #2 -> #1 reranking`);
    }
    const egMidResp = await apiFetch('/v1/audit/egress?limit=5');
    if (!egMidResp.ok) throw new Error('egress re-read failed: HTTP ' + egMidResp.status);
    const egMid = await egMidResp.json();
    if (typeof egMid.total_bytes_sent !== 'number' || !Number.isFinite(egMid.total_bytes_sent)) {
      throw new Error('egress re-read missing finite numeric total_bytes_sent');
    }
    const deltaBytes = egMid.total_bytes_sent - bytesBefore;
    if (deltaBytes !== 0 || rec1.peers_queried !== 0) throw new Error(`unexpected outbound traffic: ${deltaBytes}B, peers=${rec1.peers_queried}`);
    pulseIds = new Set([good.id, bad.id]);
    setTourStep(s2, 'done', '2. Baseline Recall ✓', `Baseline: bad #${beforeBadRank}, fix #${beforeGoodRank} (${rec1.latency_ms.toFixed(2)}ms · egress Δ=${deltaBytes} B)`, '#22c55e');

    for (let i = 0; i < 3; i++) {
      const fbG = await apiFetch('/v1/feedback', {
        method: 'POST', headers: {'content-type':'application/json'},
        body: JSON.stringify({ query_id: rec1.query_id, engram_id: good.id, reward: 1.0, session_id: `tour-eval-${i}` })
      });
      if (!fbG.ok) throw new Error('positive feedback failed: HTTP ' + fbG.status);
      const fbB = await apiFetch('/v1/feedback', {
        method: 'POST', headers: {'content-type':'application/json'},
        body: JSON.stringify({ query_id: rec1.query_id, engram_id: bad.id, reward: -1.0, session_id: `tour-eval-${i}` })
      });
      if (!fbB.ok) throw new Error('negative feedback failed: HTTP ' + fbB.status);
    }
    const rRec2 = await apiFetch('/v1/recall', {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify({ query_text: tourQuery, tags: [runTag], session_id: 'tour-agent-c', top_k: 6, include_peers: false })
    });
    if (!rRec2.ok) throw new Error('post-feedback recall failed: HTTP ' + rRec2.status);
    const rec2 = await rRec2.json();
    const afterGoodRank = rec2.winners.findIndex(w => w.engram_id === good.id) + 1;
    const hitGood2 = rec2.winners.find(w => w.engram_id === good.id);
    const hitBad2 = rec2.winners.find(w => w.engram_id === bad.id);
    if (afterGoodRank !== 1 || !(afterGoodRank < beforeGoodRank) || !hitGood2 || hitGood2.q_value <= hitGood1.q_value) {
      throw new Error(`feedback did not rerank proven fix to #1 (before=#${beforeGoodRank}, after=#${afterGoodRank})`);
    }
    if (hitBad2 && hitBad2.q_value >= hitBad1.q_value) {
      throw new Error('negative feedback did not demote bad workaround Q');
    }
    const egEndResp = await apiFetch('/v1/audit/egress?limit=5');
    if (!egEndResp.ok) throw new Error('final egress telemetry check failed');
    const egEnd = await egEndResp.json();
    if (typeof egEnd.total_bytes_sent !== 'number' || !Number.isFinite(egEnd.total_bytes_sent) || (egEnd.total_bytes_sent - bytesBefore) !== 0) {
      throw new Error('unexpected or malformed egress delta during learning phase');
    }
    setTourStep(s3, 'done', '3. Outcome Reranking ✓', `Fix promoted #${beforeGoodRank}→#1 · Q ${hitGood1.q_value.toFixed(2)}→${hitGood2.q_value.toFixed(2)} vs bad ${hitBad1.q_value.toFixed(2)}→${hitBad2 ? hitBad2.q_value.toFixed(2) : 'demoted'} (egress Δ=0 B)`, '#22c55e');

    const bResp = await apiFetch('/v1/admin/backup', {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify({ include_key: false })
    });
    if (!bResp.ok) {
      const msg = await bResp.text();
      if ((bResp.status === 400 || bResp.status === 403) && msg.includes('--backup-dir')) {
        setTourStep(s4, 'warn', '4. Anchored Backup ⚠ SKIPPED', msg, '#fbbf24');
      } else {
        setTourStep(s4, 'fail', '4. Anchored Backup ✗ FAILED', `HTTP ${bResp.status}: ${msg}`, '#f87171');
      }
    } else {
      const bRep = await bResp.json();
      const v = bRep.verification || {};
      if (v.passed && v.signer_identity_anchored && v.undeclared_artifacts_clean && v.recall_probe_ok) {
        setTourStep(s4, 'done', '4. Anchored Backup ✓', `${bRep.snapshot_name} · Ed25519+Anchored+SHA256+RecallProbe OK`, '#22c55e');
      } else {
        setTourStep(s4, 'fail', '4. Anchored Backup ✗ FAILED', (v.errors || ['verification failed']).join('; '), '#f87171');
      }
    }
  } catch (err) {
    setTourStep(s4, 'fail', 'Tour Assertion Failed ✗', err instanceof Error ? err.message : String(err), '#f87171');
  }
  refreshAll();
}

async function cleanupTourNotes() {
  const remaining = [];
  for (const id of lastTourIds) {
    try {
      const r = await apiFetch(`/v1/engrams/${encodeURIComponent(id)}/hard-switch`, {
        method: 'POST', headers: {'content-type':'application/json'},
        body: JSON.stringify({ target: 'archived', lock: false, quarantine: false, reason: 'tour_cleanup' })
      });
      if (!r.ok) { remaining.push(id); continue; }
      const res = await r.json();
      if (res?.transition?.to !== 'archived') remaining.push(id);
    } catch { remaining.push(id); }
  }
  lastTourIds = remaining;
  if (remaining.length === 0) {
    document.getElementById('btnCleanupTour').style.display = 'none';
  } else {
    setTourStep(document.getElementById('tourStep4'), 'fail', 'Cleanup Incomplete ✗', `${remaining.length} tour note(s) failed archive transition`, '#f87171');
  }
  refreshAll();
}

async function hardSwitch(id, target, quarantine) {
  await apiFetch(`/v1/engrams/${encodeURIComponent(id)}/hard-switch`, {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({ target, lock: target === 'perm', quarantine, reason: 'ui_hard_switch' })
  });
  refreshAll();
}

async function triggerSleep() {
  const r = await apiFetch('/v1/sleep', { method: 'POST' });
  if (!r.ok) {
    const feed = document.getElementById('eventFeed');
    const el = document.createElement('div');
    el.className = 'event-item threat';
    el.textContent = `[sleep] denied or failed (HTTP ${r.status})`;
    feed.prepend(el);
    return;
  }
  const res = await r.json();
  const feed = document.getElementById('eventFeed');
  const el = document.createElement('div');
  el.className = 'event-item reconfig';
  el.textContent = `[sleep] transitions=${res.tier_transitions.length} consolidated=${res.consolidated_procedural_cells} autophagy=${res.archived_with_autophagy}`;
  feed.prepend(el);
  refreshAll();
}

document.getElementById('btnTour').addEventListener('click', () => document.getElementById('tourBanner').classList.toggle('open'));
document.getElementById('btnCloseTour').addEventListener('click', () => document.getElementById('tourBanner').classList.remove('open'));
document.getElementById('btnRunTour').addEventListener('click', runLiveTour);
document.getElementById('btnCleanupTour').addEventListener('click', cleanupTourNotes);
document.getElementById('btnBackup').addEventListener('click', triggerBackup);
document.getElementById('btnSleep').addEventListener('click', triggerSleep);
document.getElementById('btnRefresh').addEventListener('click', refreshAll);
document.getElementById('btnRecall').addEventListener('click', runRecall);
document.getElementById('btnIngest').addEventListener('click', quickIngest);
document.getElementById('btnSaveConsent').addEventListener('click', saveConsent);

document.getElementById('btnInspSearch').addEventListener('click', () => { inspOffset = 0; loadInspectorPage(); });
document.getElementById('inspTier').addEventListener('change', () => { inspOffset = 0; loadInspectorPage(); });
document.getElementById('inspPrivacy').addEventListener('change', () => { inspOffset = 0; loadInspectorPage(); });
document.getElementById('inspSort').addEventListener('change', () => { inspOffset = 0; loadInspectorPage(); });
document.getElementById('inspIncludeDeleted').addEventListener('change', () => { inspOffset = 0; loadInspectorPage(); });
document.getElementById('btnInspPrev').addEventListener('click', () => { inspOffset = Math.max(0, inspOffset - INSP_LIMIT); loadInspectorPage(); });
document.getElementById('btnInspNext').addEventListener('click', () => { inspOffset += INSP_LIMIT; loadInspectorPage(); });

document.getElementById('btnScanConflicts').addEventListener('click', async () => {
  await apiFetch('/v1/contradictions/scan', { method: 'POST' });
  await loadContradictions();
  await refreshAll();
});
document.getElementById('conflictStatusFilter').addEventListener('change', loadContradictions);

document.getElementById('btnRevokeSource').addEventListener('click', async () => {
  const sid = document.getElementById('revokeSourceInput').value.trim();
  const reason = document.getElementById('revokeReasonInput').value.trim() || 'operator_revocation';
  if (!sid) return;
  const resp = await apiFetch('/v1/provenance/sources/revoke', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({ source_id: sid, reason, actor: 'ui-operator' })
  });
  const el = document.getElementById('revokeResult');
  if (!resp.ok) {
    el.innerHTML = `<span style="color:#f87171">Revocation failed: ${esc(await resp.text())}</span>`;
  } else {
    const rec = await resp.json();
    el.innerHTML = `<span style="color:#22c55e">✓ Transitively revoked ${esc(rec.source_id)} · primary=${rec.affected_engram_ids.length} · derived=${rec.derived_engram_ids.length}</span>`;
    document.getElementById('revokeSourceInput').value = '';
    await loadProvenanceTab();
    await refreshAll();
  }
});

document.getElementById('btnTraceProv').addEventListener('click', async () => {
  const eid = document.getElementById('provEngramIdInput').value.trim();
  if (!eid) return;
  const resp = await apiFetch(`/v1/engrams/${encodeURIComponent(eid)}/provenance`);
  const el = document.getElementById('provChainResult');
  if (!resp.ok) {
    el.innerHTML = `<div class="event-item threat">Not found: ${esc(eid)}</div>`;
    return;
  }
  const chain = await resp.json();
  el.innerHTML = chain.map(n => `<div class="event-item">
    <strong>depth=${n.depth}</strong> · ${esc(n.engram_id.slice(0,12))} [${esc(n.provenance.source_type)}:${esc(n.provenance.source_id)}]<br/>
    ${esc(n.content_preview)}
  </div>`).join('');
});

document.getElementById('btnRefreshRoi').addEventListener('click', loadRoiTab);
document.getElementById('btnExportRoiJson').addEventListener('click', () => {
  if (!lastRoiJson) return;
  const blob = new Blob([JSON.stringify(lastRoiJson, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'hive-roi-report.json';
  a.click();
});

document.getElementById('btnMigExport').addEventListener('click', async () => {
  const format = document.getElementById('migExportFormat').value;
  const resp = await apiFetch('/v1/migrate/export', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({ format })
  });
  if (!resp.ok) return;
  const data = await resp.json();
  document.getElementById('migExportMeta').textContent =
    `Exported ${data.exported_count} memories (excluded revoked/deleted/secrets: ${data.excluded_revoked_or_deleted}) · sha256=${data.payload_sha256.slice(0,16)}... · lossy_mappings=${(data.lossy_mappings||[]).length}`;
  document.getElementById('migExportOutput').value = data.payload;
});

document.getElementById('btnMigImport').addEventListener('click', async () => {
  const format = document.getElementById('migImportFormat').value;
  const payload = document.getElementById('migImportInput').value;
  const max_privacy_tier = document.getElementById('migPrivacyCeiling').value || null;
  const dry_run = document.getElementById('migDryRun').checked;
  if (!payload.trim()) return;
  const resp = await apiFetch('/v1/migrate/import', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({ format, payload, dry_run, max_privacy_tier, actor: 'ui-operator' })
  });
  const el = document.getElementById('migImportResult');
  if (!resp.ok) {
    el.innerHTML = `<span style="color:#f87171">Import failed: ${esc(await resp.text())}</span>`;
    return;
  }
  const job = await resp.json();
  el.innerHTML = `<span style="color:#22c55e">✓ Job ${esc(job.job_id)} [${esc(job.status)}]: imported=${job.imported_count}, duplicates=${job.skipped_duplicates}, rejected_secrets_or_revoked=${job.rejected_secrets_or_revoked}, privacy_clamped=${job.privacy_widening_blocked}, lossy=${(job.lossy_mappings||[]).length}</span>`;
  await loadMigrationJobs();
  await refreshAll();
});

async function loadEnterpriseTab() {
  const [whoResp, tenResp, audResp, verResp, fltResp, anaResp, mktResp] = await Promise.all([
    apiFetch('/v1/enterprise/whoami'),
    apiFetch('/v1/enterprise/tenants'),
    apiFetch('/v1/enterprise/audit?limit=20'),
    apiFetch('/v1/enterprise/audit/verify'),
    apiFetch('/v1/enterprise/fleet/drift'),
    apiFetch('/v1/enterprise/analytics/learning'),
    apiFetch('/v1/enterprise/marketplace')
  ]);
  if (whoResp.ok) {
    const w = await whoResp.json();
    document.getElementById('entWhoamiBadge').textContent = `${w.role} · tenant=${w.effective_tenant || w.tenant_id}`;
  }
  if (tenResp.ok) {
    const tenants = await tenResp.json();
    const sel = document.getElementById('entTenantSelect');
    const cur = sessionStorage.getItem('hive_tenant_id') || '';
    sel.innerHTML = '<option value="">All Visible Tenants</option>' +
      tenants.map(t => `<option value="${esc(t.tenant_id)}" ${t.tenant_id === cur ? 'selected' : ''}>${esc(t.tenant_id)} (${esc(t.display_name)})</option>`).join('');
  }
  if (verResp.ok) {
    const v = await verResp.json();
    const b = document.getElementById('entAuditVerifyBadge');
    b.textContent = v.verified ? `VERIFIED (${v.entries_checked} entries, ${v.checkpoints_checked} checkpoints)` : `TAMPER DETECTED (${(v.errors||[]).length})`;
    b.className = v.verified ? 'pill live' : 'pill danger';
  }
  if (audResp.ok) {
    const rows = await audResp.json();
    document.getElementById('entAuditList').innerHTML = rows.length ? rows.map(r =>
      `<div class="event-item">[#${r.seq}] <strong>${esc(r.action)}</strong> (${esc(r.outcome)}) · ${esc(r.actor)}/${esc(r.role)} · tenant=${esc(r.tenant_id)} · hash=${esc((r.entry_hash||'').slice(0,12))}...</div>`
    ).join('') : '<div class="muted">No enterprise audit entries recorded yet.</div>';
  }
  if (fltResp.ok) {
    const f = await fltResp.json();
    document.getElementById('entFleetBadge').textContent = `${f.total_enrolled} enrolled`;
    document.getElementById('entFleetSummary').innerHTML =
      `Compliant: <strong>${f.compliant_nodes}</strong> · Drifted: <strong style="color:#f59e0b">${f.drifted_nodes}</strong> · Offline: <strong>${f.offline_nodes}</strong> · Revoked: <strong style="color:#f87171">${f.revoked_nodes}</strong> · Active Policy: <code>${esc(f.active_policy_version || 'none')}</code>`;
  }
  if (anaResp.ok) {
    const a = await anaResp.json();
    const cohorts = a.published_cohorts || [];
    document.getElementById('entAnalyticsBox').innerHTML =
      `Scope: <code>${esc(a.tenant_scope)}</code> · Enforced k-floor: <strong>k &ge; ${a.k_anonymity_threshold}</strong> · Suppressed (&lt;k): <strong>${a.suppressed_small_cohorts}</strong> · Excluded revoked/deleted: <strong>${a.excluded_revoked_or_deleted}</strong>` +
      (cohorts.length ? '<div style="margin-top:6px;">' + cohorts.map(c => `<div class="event-item"><strong>${esc(c.cohort_tag)}</strong> · contributors=${c.distinct_contributors} · memories=${c.active_memories} · reuse=${(c.reuse_rate*100).toFixed(1)}% · meanQ=${c.mean_q_value.toFixed(3)}</div>`).join('') + '</div>' : '<div class="muted" style="margin-top:4px;">No cohorts currently meet k &ge; 5 distinct contributors.</div>');
  }
  if (mktResp.ok) {
    const m = await mktResp.json();
    const installedIds = new Set((m.installed || []).filter(i => i.enabled).map(i => i.id));
    const revokedIds = new Set((m.revocations || []).map(r => r.id));
    document.getElementById('entMarketplaceList').innerHTML = (m.catalog || []).map(c => {
      const state = revokedIds.has(c.id) ? '<span class="pill danger">revoked</span>'
        : installedIds.has(c.id) ? '<span class="pill live">installed</span>'
        : '<span class="pill">verified ed25519</span>';
      return `<div class="event-item" style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
        <div><strong>${esc(c.name)}</strong> <code>v${esc(c.version)}</code> ${state}<br/><span class="muted">${esc(c.description)} · scopes: ${esc((c.required_scopes||[]).join(', '))}</span></div>
        ${!revokedIds.has(c.id) && !installedIds.has(c.id) ? `<button class="sec" data-market-id="${esc(c.id)}">Install</button>` : ''}
      </div>`;
    }).join('');
  }
}

document.getElementById('entMarketplaceList').addEventListener('click', async (ev) => {
  const btn = ev.target && ev.target.closest ? ev.target.closest('button[data-market-id]') : null;
  if (!btn) return;
  const id = btn.getAttribute('data-market-id');
  if (!id) return;
  const r = await apiFetch('/v1/enterprise/marketplace/install', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({ integration_id: id })
  });
  if (r.ok) await loadEnterpriseTab();
});

document.getElementById('btnExportRoiCsv').addEventListener('click', async () => {
  const r = await apiFetch('/v1/analytics/roi?format=csv');
  if (!r.ok) return;
  const csvText = await r.text();
  const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'hive-roi-report.csv';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

document.getElementById('btnEntRefresh').addEventListener('click', loadEnterpriseTab);
document.getElementById('entTenantSelect').addEventListener('change', (ev) => {
  if (ev.target.value) sessionStorage.setItem('hive_tenant_id', ev.target.value);
  else sessionStorage.removeItem('hive_tenant_id');
  refreshAll();
  loadEnterpriseTab();
});
document.getElementById('btnEntCreateTenant').addEventListener('click', async () => {
  const tenant_id = document.getElementById('entNewTenantId').value.trim();
  const display_name = document.getElementById('entNewTenantName').value.trim() || tenant_id;
  if (!tenant_id) return;
  const r = await apiFetch('/v1/enterprise/tenants', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({ tenant_id, display_name })
  });
  const el = document.getElementById('entTenantStatus');
  if (!r.ok) { el.innerHTML = `<span style="color:#f87171">${esc(await r.text())}</span>`; return; }
  el.innerHTML = `<span style="color:#22c55e">Created tenant ${esc(tenant_id)}</span>`;
  document.getElementById('entNewTenantId').value = '';
  document.getElementById('entNewTenantName').value = '';
  await loadEnterpriseTab();
});
document.getElementById('btnEntVerifyAudit').addEventListener('click', loadEnterpriseTab);
document.getElementById('btnEntCheckpoint').addEventListener('click', async () => {
  await apiFetch('/v1/enterprise/audit/checkpoint', { method: 'POST' });
  await loadEnterpriseTab();
});

let bearerPollTimer = null;
function connectWs() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const badge = document.getElementById('wsState');
  // Never pass Bearer credentials in URL query strings (E1 security invariant);
  // when an API token is active, run an authenticated polling loop instead of WS query params.
  if (sessionStorage.getItem('hive_api_token')) {
    badge.textContent = 'WS: bearer-poll';
    badge.className = 'pill live';
    if (!bearerPollTimer) {
      bearerPollTimer = setInterval(() => { refreshAll(); }, 5000);
    }
    return;
  }
  if (bearerPollTimer) {
    clearInterval(bearerPollTimer);
    bearerPollTimer = null;
  }
  const ws = new WebSocket(`${proto}://${location.host}/v1/events`);
  ws.onopen = () => { badge.textContent = 'WS: live'; badge.className = 'pill live'; };
  ws.onclose = () => { badge.textContent = 'WS: reconnecting'; badge.className = 'pill'; setTimeout(connectWs, 1500); };
  ws.onmessage = (msg) => {
    const ev = JSON.parse(msg.data);
    const feed = document.getElementById('eventFeed');
    const cls = ev.event_type === 'threat_quarantined' ? 'threat' : ev.event_type === 'reconfigured' ? 'reconfig' : '';
    const el = document.createElement('div');
    el.className = `event-item ${cls}`;
    el.textContent = `[${new Date().toLocaleTimeString()}] ${ev.event_type}: ${JSON.stringify(ev)}`;
    feed.prepend(el);
    while (feed.children.length > 40) feed.removeChild(feed.lastChild);
    scheduleRefresh();
  };
}

refreshAll();
connectWs();
requestAnimationFrame(stepAndDrawGraph);
</script>
</body>
</html>
"#;
