use axum::response::Html;

/// Embedded zero-build Live Hive Visualizer UI served directly from `hived` at `GET /ui`.
/// Connects to `/v1/status`, `/v1/engrams`, `/v1/immune/antibodies`, and live `/v1/events` WebSocket.
pub async fn visualizer_html() -> Html<&'static str> {
    Html(HIVE_UI_HTML)
}

const HIVE_UI_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>HIVE MIND — Live Sovereign Swarm Visualizer</title>
  <style>
    :root {
      --bg: #0b0f17;
      --card: #121826;
      --border: #1f2a40;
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
      background: radial-gradient(circle at top right, #162038, var(--bg) 55%);
      color: var(--text); min-height: 100vh; padding: 20px;
    }
    header {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 12px; padding-bottom: 16px; border-bottom: 1px solid var(--border); margin-bottom: 18px;
    }
    h1 { margin: 0; font-size: 1.35rem; letter-spacing: 0.06em; display: flex; align-items: center; gap: 10px; }
    .pill {
      font-size: 0.72rem; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border);
      background: #182235; color: var(--muted); font-family: ui-monospace, monospace;
    }
    .pill.live { border-color: var(--green); color: var(--green); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .card {
      background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px;
    }
    .stat-label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
    .stat-val { font-size: 1.45rem; font-weight: 700; margin-top: 4px; font-family: ui-monospace, monospace; }
    .two-col { display: grid; grid-template-columns: 1.45fr 1fr; gap: 16px; }
    @media (max-width: 960px) { .two-col { grid-template-columns: 1fr; } }
    h2 { margin: 0 0 10px 0; font-size: 0.95rem; letter-spacing: 0.04em; color: #cbd5e1; }
    .tiers { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
    .tier-badge {
      padding: 4px 10px; border-radius: 8px; font-size: 0.75rem; font-weight: 600;
      font-family: ui-monospace, monospace; border: 1px solid var(--border);
    }
    .tier-perm { background: rgba(245,158,11,0.16); color: #fbbf24; border-color: rgba(245,158,11,0.4); }
    .tier-long { background: rgba(168,85,247,0.16); color: #c084fc; border-color: rgba(168,85,247,0.4); }
    .tier-medium { background: rgba(59,130,246,0.16); color: #60a5fa; border-color: rgba(59,130,246,0.4); }
    .tier-short { background: rgba(20,184,166,0.16); color: #2dd4bf; border-color: rgba(20,184,166,0.4); }
    .tier-temp { background: rgba(148,163,184,0.14); color: #94a3b8; }
    .tier-archived { background: rgba(239,68,68,0.12); color: #f87171; }
    .row { display: flex; gap: 8px; margin-bottom: 10px; }
    input, select, button {
      background: #0d1320; color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 8px 10px; font-size: 0.85rem;
    }
    input { flex: 1; }
    button {
      background: linear-gradient(135deg, #d97706, #f59e0b); color: #0b0f17;
      font-weight: 700; border: none; cursor: pointer;
    }
    button.sec { background: #1e293b; color: var(--text); border: 1px solid var(--border); font-weight: 500; padding: 4px 8px; font-size: 0.72rem; }
    button.danger { background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.4); }
    table { width: 100%; border-collapse: collapse; font-size: 0.8rem; }
    th, td { text-align: left; padding: 7px 6px; border-bottom: 1px solid #1b2436; vertical-align: top; }
    th { color: var(--muted); font-size: 0.7rem; text-transform: uppercase; }
    .feed {
      max-height: 360px; overflow-y: auto; font-family: ui-monospace, monospace;
      font-size: 0.75rem; display: flex; flex-direction: column; gap: 6px;
    }
    .event-item { padding: 7px 9px; border-radius: 8px; background: #0e1524; border-left: 3px solid var(--teal); }
    .event-item.threat { border-left-color: var(--red); }
    .event-item.reconfig { border-left-color: var(--accent); }
    .qbar { width: 54px; height: 6px; background: #1e293b; border-radius: 99px; overflow: hidden; display: inline-block; vertical-align: middle; margin-right: 4px; }
    .qfill { height: 100%; background: var(--teal); }
  </style>
</head>
<body>
  <header>
    <h1>HIVE MIND <span id="nodeId" class="pill">connecting...</span> <span id="pubKey" class="pill">ed25519: ...</span></h1>
    <div style="display:flex;gap:8px;align-items:center;">
      <span id="wsState" class="pill">WS: connecting</span>
      <button class="sec" onclick="triggerSleep()">Run Sleep Cycle</button>
      <button class="sec" onclick="refreshAll()">Refresh</button>
    </div>
  </header>

  <section class="grid">
    <div class="card"><div class="stat-label">Active Engrams</div><div id="statActive" class="stat-val">-</div></div>
    <div class="card"><div class="stat-label">Index Strategy</div><div id="statIndex" class="stat-val" style="font-size:1.05rem;">-</div></div>
    <div class="card"><div class="stat-label">p95 Latency</div><div id="statP95" class="stat-val">-</div></div>
    <div class="card"><div class="stat-label">Wake Budget (K)</div><div id="statK" class="stat-val">-</div></div>
    <div class="card"><div class="stat-label">FL Round</div><div id="statFl" class="stat-val">-</div></div>
    <div class="card"><div class="stat-label">Immune Antibodies</div><div id="statAb" class="stat-val">-</div></div>
  </section>

  <div class="two-col">
    <div class="card">
      <h2>Micro-Actor Recall Auction Console</h2>
      <div class="row">
        <input id="recallInput" placeholder="Query the hive (e.g. federated agent memory backoff)..." />
        <select id="slaSelect">
          <option value="reflex">Reflex (10ms)</option>
          <option value="standard" selected>Standard (50ms)</option>
          <option value="deep">Deep (250ms)</option>
        </select>
        <button onclick="runRecall()">Recall</button>
      </div>
      <div id="recallResults" style="margin-bottom:14px;font-size:0.8rem;color:var(--muted);"></div>

      <h2>Memory Tier Distribution & Active Engrams</h2>
      <div id="tierBadges" class="tiers"></div>
      <div style="max-height:360px;overflow-y:auto;">
        <table>
          <thead><tr><th>Tier</th><th>Content</th><th>Q</th><th>Privacy</th><th>Hard Switch</th></tr></thead>
          <tbody id="engramRows"></tbody>
        </table>
      </div>
    </div>

    <div style="display:flex;flex-direction:column;gap:16px;">
      <div class="card">
        <h2>Live WebSocket Swarm Feed (/v1/events)</h2>
        <div id="eventFeed" class="feed">
          <div class="event-item">Waiting for live hive events...</div>
        </div>
      </div>

      <div class="card">
        <h2>Digital Immune Antibodies</h2>
        <div id="antibodyFeed" class="feed" style="max-height:220px;">
          <div class="event-item">No defensive antibodies recorded yet.</div>
        </div>
      </div>
    </div>
  </div>

<script>
const esc = (s) => String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));

async function refreshAll() {
  const [st, engs, abs] = await Promise.all([
    fetch('/v1/status').then(r => r.json()),
    fetch('/v1/engrams').then(r => r.json()),
    fetch('/v1/immune/antibodies').then(r => r.json()),
  ]);
  document.getElementById('nodeId').textContent = st.node_id;
  document.getElementById('pubKey').textContent = 'ed25519:' + (st.public_key_hex || '').slice(0, 12);
  document.getElementById('statActive').textContent = `${st.active_engrams} / ${st.total_engrams}`;
  document.getElementById('statIndex').textContent = st.telemetry.current_profile.index_strategy;
  document.getElementById('statP95').textContent = st.telemetry.p95_latency_ms.toFixed(2) + 'ms';
  document.getElementById('statK').textContent = `${st.telemetry.current_profile.k_wake} (re:${st.telemetry.reconfig_count})`;
  document.getElementById('statFl').textContent = String(st.fl_round);
  document.getElementById('statAb').textContent = String(st.antibody_count);

  const order = ['perm','long','medium','short','temp','archived'];
  document.getElementById('tierBadges').innerHTML = order.map(t =>
    `<span class="tier-badge tier-${t}">${t.toUpperCase()}: ${st.tier_counts[t] || 0}</span>`
  ).join('');

  document.getElementById('engramRows').innerHTML = engs.slice(0, 50).map(e => `
    <tr>
      <td><span class="tier-badge tier-${esc(e.tier)}">${esc(e.tier)}</span></td>
      <td>${esc(e.content.slice(0, 110))}${e.quarantined ? ' <strong style="color:#f87171">[QUARANTINED]</strong>' : ''}</td>
      <td><span class="qbar"><span class="qfill" style="width:${Math.round(e.q_value*100)}%"></span></span>${e.q_value.toFixed(2)}</td>
      <td><span class="pill">${esc(e.privacy_tier)}</span></td>
      <td style="white-space:nowrap;">
        <button class="sec" onclick="hardSwitch('${esc(e.id)}','perm',false)">Perm</button>
        <button class="sec danger" onclick="hardSwitch('${esc(e.id)}','temp',true)">Quarantine</button>
      </td>
    </tr>
  `).join('');

  const abEl = document.getElementById('antibodyFeed');
  abEl.innerHTML = abs.length === 0
    ? '<div class="event-item">No defensive antibodies recorded yet.</div>'
    : abs.map(a => `<div class="event-item threat"><strong>${esc(a.threat_category)}</strong> [${esc(a.tlp)}]<br/>id=${esc(a.antibody_id)} attestors=${(a.attesting_nodes||[]).length}</div>`).join('');
}

async function runRecall() {
  const q = document.getElementById('recallInput').value.trim();
  if (!q) return;
  const sla = document.getElementById('slaSelect').value;
  const res = await fetch('/v1/recall', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({
      query_id: '', query_text: q, desired_kind: null, tags: [],
      session_id: 'ui-console', caller_zone: 'local', sla, top_k: 6, include_peers: true
    })
  }).then(r => r.json());
  document.getElementById('recallResults').innerHTML =
    `<div>Auction: <strong>${res.winners.length}</strong> winners · woken=${res.woken_local_actors} · peers=${res.peers_queried} · ${res.latency_ms.toFixed(2)}ms (${esc(res.index_strategy)})</div>` +
    res.winners.map(w => `<div style="margin-top:6px;padding:6px;background:#0e1524;border-radius:6px;">
      <span class="tier-badge tier-${esc(w.tier)}">${esc(w.tier)}</span>
      <strong>bid=${w.bid_score.toFixed(3)}</strong> (hop=${w.hop_depth}, origin=${esc(w.origin_node)}): ${esc(w.content)}
    </div>`).join('');
  refreshAll();
}

async function hardSwitch(id, target, quarantine) {
  await fetch(`/v1/engrams/${encodeURIComponent(id)}/hard-switch`, {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({ target, lock: target === 'perm', quarantine, reason: 'ui_hard_switch' })
  });
  refreshAll();
}

async function triggerSleep() {
  await fetch('/v1/sleep', { method: 'POST' });
  refreshAll();
}

function connectWs() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${location.host}/v1/events`);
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
    refreshAll();
  };
}

refreshAll();
connectWs();
</script>
</body>
</html>
"#;
