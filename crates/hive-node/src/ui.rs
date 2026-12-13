use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{Html, IntoResponse};

/// Embedded zero-build Live Hive Control Plane UI served directly from `hived` at `GET /ui`.
/// Includes strict CSP & anti-framing headers, granular Federation Consent checkboxes, durable
/// Outbound Egress Audit Log (with lifetime counters & outcomes), zero-false-positive Interactive
/// Tour with disposable note cleanup, anchored Verified Backup, HTML5 Canvas Swarm Graph,
/// local-first Recall Auction console, 1-click Perm/Quarantine controls, and `/v1/events` WS feed.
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
    (headers, Html(HIVE_UI_HTML))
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
      gap: 12px; padding-bottom: 14px; border-bottom: 1px solid var(--border); margin-bottom: 16px;
    }
    h1 { margin: 0; font-size: 1.35rem; letter-spacing: 0.06em; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .pill {
      font-size: 0.72rem; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border);
      background: #162035; color: var(--muted); font-family: ui-monospace, monospace;
    }
    .pill.live { border-color: var(--green); color: var(--green); }
    .pill.warn { border-color: var(--accent); color: var(--accent); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 16px; }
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
    .stat-val { font-size: 1.3rem; font-weight: 700; margin-top: 4px; font-family: ui-monospace, monospace; }
    .two-col { display: grid; grid-template-columns: 1.45fr 1fr; gap: 16px; }
    @media (max-width: 960px) { .two-col { grid-template-columns: 1fr; } }
    h2 { margin: 0 0 10px 0; font-size: 0.92rem; letter-spacing: 0.04em; color: #cbd5e1; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
    .tiers { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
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
    input, select, button {
      background: #0c1220; color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 8px 10px; font-size: 0.84rem;
    }
    input[type="text"], input:not([type]) { flex: 1; min-width: 180px; }
    input[type="checkbox"] { width: auto; accent-color: var(--accent); }
    button {
      background: linear-gradient(135deg, #d97706, #f59e0b); color: #0b0f17;
      font-weight: 700; border: none; cursor: pointer;
    }
    button.sec { background: #1e293b; color: var(--text); border: 1px solid var(--border); font-weight: 500; padding: 5px 9px; font-size: 0.74rem; }
    button.danger { background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.4); }
    label.check { font-size: 0.74rem; color: var(--muted); display: inline-flex; align-items: center; gap: 5px; cursor: pointer; }
    canvas#swarmGraph {
      width: 100%; height: 280px; background: radial-gradient(circle at center, #0e182e, #070b13);
      border: 1px solid var(--border); border-radius: 10px; display: block; cursor: pointer;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.78rem; }
    th, td { text-align: left; padding: 6px 5px; border-bottom: 1px solid #1a2436; vertical-align: top; }
    th { color: var(--muted); font-size: 0.68rem; text-transform: uppercase; position: sticky; top: 0; background: var(--card); z-index: 1; }
    .feed {
      max-height: 220px; overflow-y: auto; font-family: ui-monospace, monospace;
      font-size: 0.73rem; display: flex; flex-direction: column; gap: 6px;
    }
    .event-item { padding: 7px 9px; border-radius: 8px; background: #0d1424; border-left: 3px solid var(--teal); }
    .event-item.threat { border-left-color: var(--red); }
    .event-item.reconfig { border-left-color: var(--accent); }
    .event-item.ok { border-left-color: var(--green); }
    .qbar { width: 48px; height: 6px; background: #1e293b; border-radius: 99px; overflow: hidden; display: inline-block; vertical-align: middle; margin-right: 4px; }
    .qfill { display: block; height: 100%; background: var(--teal); }
  </style>
</head>
<body>
  <header>
    <h1>
      HIVE MIND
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
      <div class="tour-step" id="tourStep1"><strong>1. Store Balanced Pair</strong><br/><span style="color:var(--muted)">Ingest 2 identical-tier disposable notes (proven fix + bad workaround).</span></div>
      <div class="tour-step" id="tourStep2"><strong>2. Cross-Agent Recall</strong><br/><span style="color:var(--muted)">Assert both IDs retrieve &amp; measure real egress byte delta.</span></div>
      <div class="tour-step" id="tourStep3"><strong>3. Outcome Learning</strong><br/><span style="color:var(--muted)">Apply +1.0 / -1.0 feedback, re-run identical query, assert rank #1 &amp; Q shift.</span></div>
      <div class="tour-step" id="tourStep4"><strong>4. Anchored Backup</strong><br/><span style="color:var(--muted)">Create &amp; verify anchored online SQLite snapshot (or explicitly report skipped/failed).</span></div>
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

  <div class="two-col">
    <div style="display:flex;flex-direction:column;gap:16px;">
      <div class="card">
        <h2>Live Force-Directed Swarm Graph <span id="graphMeta" class="pill">0 nodes · 0 edges</span></h2>
        <canvas id="swarmGraph" width="760" height="280"></canvas>
        <div id="selectedNode" style="margin-top:8px;font-size:0.78rem;color:var(--muted);">Click any engram node to inspect or hard-switch its tier.</div>
      </div>

      <div class="card">
        <h2>Micro-Actor Recall Auction Console</h2>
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
        <div id="recallResults" style="margin-bottom:12px;font-size:0.79rem;color:var(--muted);"></div>

        <h2>Memory Tier Distribution &amp; Active Engrams</h2>
        <div id="tierBadges" class="tiers"></div>
        <div style="max-height:280px;overflow-y:auto;">
          <table>
            <thead><tr><th>Tier</th><th>Content</th><th>Q</th><th>Privacy</th><th>Hard Switch</th></tr></thead>
            <tbody id="engramRows"></tbody>
          </table>
        </div>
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
        <div id="backupStatus" style="font-size:0.74rem;color:var(--muted);margin-bottom:8px;"></div>
        <div id="egressFeed" class="feed" style="max-height:150px;">
          <div class="event-item ok">Zero outbound network payloads recorded.</div>
        </div>
      </div>

      <div class="card">
        <h2>Quick Ingest (Create Micro-Actor)</h2>
        <div class="row">
          <input id="ingestInput" type="text" placeholder="Store a new local-only memory..." />
          <select id="ingestTier">
            <option value="short" selected>Short</option>
            <option value="temp">Temp</option>
            <option value="medium">Medium</option>
            <option value="long">Long</option>
            <option value="perm">Perm</option>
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
        <div id="antibodyFeed" class="feed" style="max-height:170px;">
          <div class="event-item">No defensive antibodies recorded yet.</div>
        </div>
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

function apiHeaders(extra = {}) {
  const tok = sessionStorage.getItem('hive_api_token');
  return tok ? { ...extra, Authorization: 'Bearer ' + tok } : extra;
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

async function refreshAll() {
  const [st, engs, abs, gr, eg] = await Promise.all([
    apiFetch('/v1/status').then(r => r.json()),
    apiFetch('/v1/engrams?limit=100').then(r => r.json()),
    apiFetch('/v1/immune/antibodies').then(r => r.json()),
    apiFetch('/v1/graph').then(r => r.json()),
    apiFetch('/v1/audit/egress?limit=25').then(r => r.json()),
  ]);
  document.getElementById('nodeId').textContent = st.node_id;
  document.getElementById('pubKey').textContent = 'ed25519:' + (st.public_key_hex || '').slice(0, 12);
  document.getElementById('statActive').textContent = `${st.active_engrams} / ${st.total_engrams}`;
  document.getElementById('statIndex').textContent = st.telemetry.current_profile.index_strategy;
  document.getElementById('statP95').textContent = st.telemetry.p95_latency_ms.toFixed(2) + 'ms';
  document.getElementById('statK').textContent = `${st.telemetry.current_profile.k_wake} (re:${st.telemetry.reconfig_count})`;
  document.getElementById('statAb').textContent = String(st.antibody_count);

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

  document.getElementById('engramRows').innerHTML = engs.slice(0, 50).map(e => `
    <tr>
      <td><span class="tier-badge tier-${esc(e.tier)}">${esc(e.tier)}</span></td>
      <td>${esc(e.content.slice(0, 95))}${e.quarantined ? ' <strong style="color:#f87171">[QUARANTINED]</strong>' : ''}</td>
      <td><span class="qbar"><span class="qfill" style="width:${Math.round(e.q_value*100)}%"></span></span>${e.q_value.toFixed(2)}</td>
      <td><span class="pill">${esc(e.privacy_tier)}</span></td>
      <td style="white-space:nowrap;">
        <button class="sec" data-action="hard-switch" data-id="${esc(e.id)}" data-target="perm" data-quarantine="false">Perm</button>
        <button class="sec danger" data-action="hard-switch" data-id="${esc(e.id)}" data-target="temp" data-quarantine="true">Quarantine</button>
      </td>
    </tr>
  `).join('');

  const abEl = document.getElementById('antibodyFeed');
  abEl.innerHTML = abs.length === 0
    ? '<div class="event-item">No defensive antibodies recorded yet.</div>'
    : abs.map(a => `<div class="event-item threat"><strong>${esc(a.threat_category)}</strong> [${esc(a.tlp)}]<br/>id=${esc(a.antibody_id)} attestors=${(a.attesting_nodes||[]).length}</div>`).join('');

  syncGraph(gr.nodes || [], gr.edges || []);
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

document.addEventListener('click', (ev) => {
  const btn = ev.target.closest('button[data-action="hard-switch"]');
  if (!btn) return;
  const id = btn.getAttribute('data-id');
  const target = btn.getAttribute('data-target');
  const quarantine = btn.getAttribute('data-quarantine') === 'true';
  if (id && target) hardSwitch(id, target, quarantine);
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
      `<button class="sec" data-action="hard-switch" data-id="${esc(hit.id)}" data-target="perm" data-quarantine="false">Pin Perm</button> ` +
      `<button class="sec danger" data-action="hard-switch" data-id="${esc(hit.id)}" data-target="temp" data-quarantine="true">Quarantine</button>`;
  }
});

async function quickIngest() {
  const el = document.getElementById('ingestInput');
  const content = el.value.trim();
  if (!content) return;
  const tier = document.getElementById('ingestTier').value;
  await apiFetch('/v1/ingest', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({ content, kind: 'fact', tier, privacy_tier: 'local_only', tags: [], importance: tier === 'perm' ? 10 : 6 })
  });
  el.value = '';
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
    res.winners.map(w => `<div style="margin-top:6px;padding:6px;background:#0d1424;border-radius:6px;">
      <span class="tier-badge tier-${esc(w.tier)}">${esc(w.tier)}</span>
      <strong>bid=${w.bid_score.toFixed(3)}</strong> (hop=${w.hop_depth}, origin=${esc(w.origin_node)}): ${esc(w.content)}
    </div>`).join('');
  refreshAll();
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
  // Query intentionally shares slightly higher initial lexical overlap with the bad workaround
  // so baseline ranks bad #1 and good #2, proving genuine MemRL reranking (#2 -> #1) after feedback!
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

    // 1. Ingest TWO balanced disposable notes (identical tier=short, kind=procedural, importance=5)
    // Track each ID immediately on creation so partial failures remain cleanable.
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

    // 2. Recall from Agent B & assert both IDs retrieved, baseline bad > good, and measured egress delta == 0 B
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

    // 3. Apply +1.0 to proven fix & -1.0 to bad workaround, re-run IDENTICAL query, assert strict rank jump (#2 -> #1)!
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

    // 4. Anchored online backup — ONLY treat explicit unconfigured `--backup-dir` (HTTP 400) as SKIPPED; all other errors FAIL!
    const bResp = await apiFetch('/v1/admin/backup', {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify({ include_key: false })
    });
    if (!bResp.ok) {
      const msg = await bResp.text();
      if (bResp.status === 400 && msg.includes('--backup-dir')) {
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
      if (!r.ok) {
        remaining.push(id);
        continue;
      }
      const res = await r.json();
      if (res?.transition?.to !== 'archived') {
        remaining.push(id);
      }
    } catch {
      remaining.push(id);
    }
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
  const res = await apiFetch('/v1/sleep', { method: 'POST' }).then(r => r.json());
  const feed = document.getElementById('eventFeed');
  const el = document.createElement('div');
  el.className = 'event-item reconfig';
  el.textContent = `[sleep] transitions=${res.tier_transitions.length} consolidated=${res.consolidated_procedural_cells} autophagy=${res.archived_with_autophagy}`;
  feed.prepend(el);
  refreshAll();
}

document.getElementById('btnTour').addEventListener('click', () => {
  document.getElementById('tourBanner').classList.toggle('open');
});
document.getElementById('btnCloseTour').addEventListener('click', () => {
  document.getElementById('tourBanner').classList.remove('open');
});
document.getElementById('btnRunTour').addEventListener('click', runLiveTour);
document.getElementById('btnCleanupTour').addEventListener('click', cleanupTourNotes);
document.getElementById('btnBackup').addEventListener('click', triggerBackup);
document.getElementById('btnSleep').addEventListener('click', triggerSleep);
document.getElementById('btnRefresh').addEventListener('click', refreshAll);
document.getElementById('btnRecall').addEventListener('click', runRecall);
document.getElementById('btnIngest').addEventListener('click', quickIngest);
document.getElementById('btnSaveConsent').addEventListener('click', saveConsent);

function connectWs() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const tok = sessionStorage.getItem('hive_api_token');
  const qs = tok ? `?token=${encodeURIComponent(tok)}` : '';
  const ws = new WebSocket(`${proto}://${location.host}/v1/events${qs}`);
  const badge = document.getElementById('wsState');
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
