function syncConsentCheckboxesFromPolicy(pol) {
  if (!pol || consentDirty) return;
  byId('consentModeSelect').value = pol.mode || 'local_only';
  byId('chkRecall').checked = Boolean(pol.allow_peer_recall);
  byId('chkFl').checked = Boolean(pol.allow_fl_updates);
  byId('chkGossip').checked = Boolean(pol.allow_gossip);
  byId('chkDiscovery').checked = Boolean(pol.allow_peer_discovery);
  byId('chkStripMeta').checked = pol.strip_query_metadata !== false;
}

const CONSENT_PRESETS = {
  local_only: [false, false, false, false],
  explicit_opt_in: [true, false, false, true],
  mesh_enabled: [true, true, true, true],
};

byId('consentModeSelect').addEventListener('change', (ev) => {
  consentDirty = true;
  const preset = CONSENT_PRESETS[ev.target.value];
  if (!preset) return;
  byId('chkRecall').checked = preset[0];
  byId('chkFl').checked = preset[1];
  byId('chkGossip').checked = preset[2];
  byId('chkDiscovery').checked = preset[3];
});
for (const cid of ['chkRecall', 'chkFl', 'chkGossip', 'chkDiscovery', 'chkStripMeta']) {
  byId(cid).addEventListener('change', () => { consentDirty = true; });
}

function buildInspectorUrl() {
  const p = new URLSearchParams();
  const q = byId('inspQuery').value.trim(), tier = byId('inspTier').value;
  const priv = byId('inspPrivacy').value, sort = byId('inspSort').value, incDel = byId('inspIncludeDeleted').checked;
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

function buildEngramRow(e) {
  const src = e.provenance ? e.provenance.source_type + ':' + e.provenance.source_id : 'unknown';
  const toggleBtn = (e.deleted_at || e.quarantined)
    ? h('button', { class: 'sec good', 'data-action': 'restore', 'data-id': e.id }, 'Restore')
    : h('button', { class: 'sec danger', 'data-action': 'soft-delete', 'data-id': e.id }, 'Delete');
  return h('tr', null,
    h('td', null, tierBadgeEl(e.tier)),
    h('td', null,
      h('div', null, String(e.content || '').slice(0, 110) + ' ',
        e.quarantined ? [h('strong', { style: 'color:#f87171' }, '[QUARANTINED]'), ' '] : null,
        e.deleted_at ? [h('strong', { style: 'color:#f87171' }, '[DELETED]'), ' '] : null,
        e.provenance?.revoked ? [h('strong', { style: 'color:#f87171' }, '[REVOKED]'), ' '] : null,
        e.superseded_by ? pillEl('warn', 'superseded') : null
      ),
      h('div', { class: 'muted mono', style: 'font-size:0.68rem;' }, 'src=' + src + ' · id=' + String(e.id).slice(0, 8))
    ),
    h('td', null, qbarEl(e.q_value), Number(e.q_value || 0).toFixed(2)),
    h('td', null, pillEl('', e.privacy_tier)),
    h('td', { style: 'white-space:nowrap;' },
      h('button', { class: 'sec', 'data-action': 'inspect', 'data-id': e.id }, 'Inspect'), ' ',
      h('button', { class: 'sec', 'data-action': 'hard-switch', 'data-id': e.id, 'data-target': 'perm', 'data-quarantine': 'false' }, 'Perm'), ' ',
      toggleBtn
    )
  );
}

async function loadInspectorPage() {
  const resp = await apiFetch(buildInspectorUrl());
  if (!resp.ok) return;
  const page = await resp.json(), items = page.items || [];
  byId('inspectorMeta').textContent = page.total_matching + ' matching / ' + page.total_in_store + ' total · ' + (page.query_ms || 0).toFixed(2) + 'ms';
  const pageNum = Math.floor((page.offset || 0) / INSP_LIMIT) + 1;
  const totalPages = Math.max(1, Math.ceil((page.total_matching || 0) / INSP_LIMIT));
  byId('inspPageInfo').textContent = 'Page ' + pageNum + ' of ' + totalPages + ' (showing ' + items.length + ' of ' + page.total_matching + ')';
  byId('btnInspPrev').disabled = (page.offset || 0) <= 0;
  byId('btnInspNext').disabled = !page.has_more;
  const rowsEl = byId('engramRows');
  if (!items.length) setDom(rowsEl, h('tr', null, h('td', { colspan: '5', class: 'muted' }, 'No memories match current filter.')));
  else setDom(rowsEl, items.map(buildEngramRow));
}

function buildDetailHistoryBoxes(d) {
  const rein = (d.reinforcement_history || []).slice(-6).reverse();
  const tiers = (d.tier_history || []).slice(-6).reverse();
  const deps = (d.dependencies || []).slice(0, 8);
  return h('div', { class: 'even-col', style: 'margin-top:8px;' },
    h('div', { class: 'side-box' },
      h('strong', null, 'Reinforcement & Tier History'),
      rein.length ? rein.map(r => h('div', { class: 'mono' }, 'reward=' + r.reward.toFixed(2) + ' Q:' + r.q_before.toFixed(2) + '→' + r.q_after.toFixed(2) + ' (' + r.session_id + ')')) : h('span', { class: 'muted' }, 'No reinforcement events yet.'),
      h('hr', { style: 'border-color:#1e2b45;' }),
      tiers.length ? tiers.map(t => h('div', { class: 'mono' }, t.from_tier + '→' + t.to_tier + ' (' + t.reason + ')')) : h('span', { class: 'muted' }, 'No tier transitions recorded yet.')
    ),
    h('div', { class: 'side-box' },
      h('strong', null, 'Dependencies (' + (d.dependencies || []).length + ') & Chain (' + (d.provenance_chain || []).length + ')'),
      deps.length ? deps.map(dep => h('div', { class: 'mono' }, '[' + dep.direction + ':' + dep.edge_type + '] ' + String(dep.engram_id).slice(0, 8) + ': ' + dep.content_preview)) : h('span', { class: 'muted' }, 'No graph dependencies.')
    )
  );
}

function buildDetailProvCard(prov) {
  return h('div', { class: 'side-box' }, h('strong', null, 'Provenance & Citation'),
    h('div', { class: 'mono', style: 'margin-top:4px;' }, 'source_id: ' + prov.source_id + ' (' + prov.source_type + ')'),
    h('div', { class: 'mono' }, 'revision: ' + (prov.revision || 'v1') + ' · author: ' + (prov.author_agent || 'unknown')),
    h('div', { class: 'mono' }, 'location: ' + (prov.location || 'none')),
    h('div', { class: 'mono' }, 'sha256: ' + String(prov.content_digest || '').slice(0, 24) + '...'),
    pillEl('warn', prov.verification_status || 'recorded_origin_unverified_truth', 'margin-top:4px;display:inline-block;'));
}

function buildDetailHeaderBar(s) {
  const delBtn = (s.deleted_at || s.quarantined)
    ? h('button', { class: 'sec good', 'data-action': 'restore', 'data-id': s.id }, 'Restore')
    : h('button', { class: 'sec danger', 'data-action': 'soft-delete', 'data-id': s.id }, 'Soft Delete');
  return h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;' },
    h('strong', null, 'Memory Inspector · ', h('span', { class: 'mono' }, s.id)),
    h('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;' },
      h('button', { class: 'sec', 'data-action': 'pin', 'data-id': s.id }, 'Pin Perm'),
      h('button', { class: 'sec danger', 'data-action': 'quarantine', 'data-id': s.id }, 'Quarantine'),
      h('button', { class: 'sec', 'data-action': 'forget', 'data-id': s.id }, 'Forget'), delBtn,
      h('button', { class: 'sec', 'data-action': 'close-detail' }, 'Close')));
}

async function openInspectorDetail(id) {
  const box = byId('inspectorDetail');
  box.style.display = 'block';
  setDom(box, h('div', { class: 'muted' }, 'Loading memory inspection detail...'));
  const resp = await apiFetch('/v1/engrams/' + encodeURIComponent(id));
  if (!resp.ok) { setDom(box, h('div', { style: 'color:#f87171' }, 'Failed to inspect ' + id + ': HTTP ' + resp.status)); return; }
  const d = await resp.json(), s = d.summary, sb = d.score_breakdown || {};
  const contribs = (sb.contributions || []).map(c => pillEl('', c.name + ': ' + c.raw_value.toFixed(2) + '×' + c.weight.toFixed(2) + '=' + (c.contribution >= 0 ? '+' : '') + c.contribution.toFixed(2)));
  setDom(box, buildDetailHeaderBar(s),
    h('div', { style: 'margin-top:8px;' }, h('textarea', { id: 'editEngramContent', style: 'min-height:60px;' }, s.content),
      h('div', { class: 'row', style: 'margin-top:6px;' }, h('input', { id: 'editEngramReason', type: 'text', placeholder: 'Audit reason for correction', value: 'operator_content_correction' }), h('button', { class: 'sec', 'data-action': 'save-correction', 'data-id': s.id }, 'Save Correction (Audited)'))),
    h('div', { class: 'even-col', style: 'margin-top:8px;' }, buildDetailProvCard(s.provenance || {}),
      h('div', { class: 'side-box' }, h('strong', null, 'Named Score Breakdown (Confidence Q=' + s.q_value.toFixed(3) + ')'),
        h('div', { class: 'muted', style: 'margin:4px 0;' }, sb.explanation || ''),
        h('div', { style: 'display:flex;flex-wrap:wrap;gap:4px;' }, contribs))),
    buildDetailHistoryBoxes(d)
  );
}

function updateConsentBadge(pol) {
  const mode = pol.mode || 'local_only';
  const cBadge = byId('consentBadge');
  cBadge.textContent = 'consent: ' + mode;
  cBadge.className = mode === 'local_only' ? 'pill live' : 'pill warn';
  syncConsentCheckboxesFromPolicy(pol);
}

function updateStatusHeader(st, conflicts, ibx) {
  byId('nodeId').textContent = st.node_id;
  byId('pubKey').textContent = 'ed25519:' + String(st.public_key_hex || '').slice(0, 12);
  byId('statActive').textContent = st.active_engrams + ' / ' + st.total_engrams;
  byId('statIndex').textContent = st.telemetry.current_profile.index_strategy;
  byId('statP95').textContent = st.telemetry.p95_latency_ms.toFixed(2) + 'ms';
  byId('statK').textContent = st.telemetry.current_profile.k_wake + ' (re:' + st.telemetry.reconfig_count + ')';
  byId('statAb').textContent = String(st.antibody_count);
  byId('tabConflictBadge').textContent = String((conflicts || []).length);
  if (ibx) { const u = String(ibx.unread ?? ibx.total ?? 0); byId('statInbox').textContent = u; byId('tabInboxBadge').textContent = u; }
  updateConsentBadge(st.federation_policy || { mode: 'local_only' });
  setDom(byId('tierBadges'), ['perm', 'long', 'medium', 'short', 'temp', 'archived'].map(t => tierBadgeEl(t, t.toUpperCase() + ': ' + (st.tier_counts[t] || 0))));
}

function buildEgressRow(e) {
  const httpNote = e.http_status ? ' HTTP ' + e.http_status : '';
  const head = ' → ' + e.target_peer + ' [' + String(e.outcome || 'sent').toUpperCase() + ' ' + e.bytes_sent + 'B' + httpNote + ']';
  const fields = (e.fields_sent || []).join(', ') || 'none';
  return h('div', { class: 'event-item ' + (e.allowed ? 'reconfig' : 'threat') },
    h('strong', null, e.kind), head, h('br'),
    'fields=' + fields + ' · meta_stripped=' + e.metadata_stripped,
    e.reason ? [h('br'), h('em', null, e.reason)] : null);
}

function renderEgressAndAntibodies(eg, abs) {
  const bytes = eg.total_bytes_sent || 0, blocked = eg.blocked_count || 0;
  byId('statEgress').textContent = bytes + ' B';
  const egMeta = byId('egressMeta');
  egMeta.textContent = bytes + ' B lifetime · ' + blocked + ' blocked' + (eg.truncated ? ' (window truncated)' : '');
  egMeta.className = bytes === 0 ? 'pill live' : 'pill warn';
  const entries = eg.entries || [], egEl = byId('egressFeed');
  setDom(egEl, entries.length ? entries.map(buildEgressRow) : h('div', { class: 'event-item ok' }, 'Zero outbound network payloads recorded.'));
  const abEl = byId('antibodyFeed');
  setDom(abEl, abs.length ? abs.map(a => h('div', { class: 'event-item threat' }, h('strong', null, a.threat_category), ' [' + a.tlp + ']', h('br'), 'id=' + a.antibody_id + ' attestors=' + (a.attesting_nodes || []).length)) : h('div', { class: 'event-item' }, 'No defensive antibodies recorded yet.'));
}

async function fetchJsonOr(url, fallback) {
  const r = await apiFetch(url).catch(() => null);
  return (r && r.ok) ? r.json() : fallback;
}

async function refreshAll() {
  const [st, abs, gr, eg, conflicts, ibx] = await Promise.all([
    fetchJsonOr('/v1/status', null),
    fetchJsonOr('/v1/immune/antibodies', []),
    fetchJsonOr('/v1/graph', { nodes: [], edges: [] }),
    fetchJsonOr('/v1/audit/egress?limit=25', { entries: [], total_bytes_sent: 0, blocked_count: 0 }),
    fetchJsonOr('/v1/contradictions?status=open', []),
    fetchJsonOr('/v1/inbox?status=pending&limit=1', null),
  ]);
  if (!st) { byId('nodeId').textContent = 'auth required'; return; }
  updateStatusHeader(st, conflicts, ibx);
  renderEgressAndAntibodies(eg, abs);
  syncGraph(gr.nodes || [], gr.edges || []);
  await Promise.all([loadInspectorPage(), loadCortexSnapshot(false), refreshBloodStatus()]);
}

function syncGraph(nodes, edges) {
  const prev = new Map(graphNodes.map(n => [n.id, n]));
  const canvas = byId('swarmGraph'), w = canvas.width, hgt = canvas.height;
  graphNodes = nodes.slice(0, 80).map((n, i) => {
    const old = prev.get(n.id), a = (i / Math.max(1, nodes.length)) * Math.PI * 2;
    return { ...n, x: old ? old.x : w / 2 + Math.cos(a) * (70 + (i % 4) * 32), y: old ? old.y : hgt / 2 + Math.sin(a) * (50 + (i % 3) * 28), vx: old ? old.vx : 0, vy: old ? old.vy : 0 };
  });
  graphEdges = edges;
  byId('graphMeta').textContent = graphNodes.length + ' nodes · ' + graphEdges.length + ' edges';
}

function stepAndDrawGraph() {
  if (activeTab === 'overview') drawOverviewGraph();
  requestAnimationFrame(stepAndDrawGraph);
}

function paintOverviewEdges(ctx, byMap) {
  for (const e of graphEdges) {
    const s = byMap.get(e.source), t = byMap.get(e.target);
    if (!s || !t) continue;
    s.vx += (t.x - s.x) * 0.003; s.vy += (t.y - s.y) * 0.003; t.vx -= (t.x - s.x) * 0.003; t.vy -= (t.y - s.y) * 0.003;
    const stroke = e.edge_type === 'contradicts' ? 'rgba(239,68,68,0.65)' : (e.pheromone > 0.1 ? 'rgba(245,158,11,0.65)' : 'rgba(100,116,139,0.28)');
    ctx.beginPath(); ctx.moveTo(s.x, s.y); ctx.lineTo(t.x, t.y);
    ctx.strokeStyle = stroke; ctx.lineWidth = Math.min(3.5, 1 + (e.pheromone || 0)); ctx.stroke();
  }
}

function drawOverviewGraph() {
  const canvas = byId('swarmGraph'), ctx = canvas.getContext('2d'), w = canvas.width, hgt = canvas.height;
  ctx.clearRect(0, 0, w, hgt);
  for (let i = 0; i < graphNodes.length; i++) {
    const a = graphNodes[i];
    a.vx += (w / 2 - a.x) * 0.0018; a.vy += (hgt / 2 - a.y) * 0.0018;
    for (let j = i + 1; j < graphNodes.length; j++) {
      const b = graphNodes[j], dx = a.x - b.x, dy = a.y - b.y, f = 140 / (dx * dx + dy * dy + 24);
      a.vx += dx * f * 0.06; a.vy += dy * f * 0.06; b.vx -= dx * f * 0.06; b.vy -= dy * f * 0.06;
    }
  }
  paintOverviewEdges(ctx, new Map(graphNodes.map(n => [n.id, n])));
  for (const n of graphNodes) {
    n.vx *= 0.85; n.vy *= 0.85;
    n.x = Math.max(16, Math.min(w - 16, n.x + n.vx)); n.y = Math.max(16, Math.min(hgt - 16, n.y + n.vy));
    const r = 4 + Math.round((n.q_value || 0.5) * 6);
    if (pulseIds.has(n.id)) { ctx.beginPath(); ctx.arc(n.x, n.y, r + 6, 0, Math.PI * 2); ctx.fillStyle = 'rgba(245,158,11,0.28)'; ctx.fill(); }
    ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2); ctx.fillStyle = TIER_COLORS[n.tier] || '#94a3b8'; ctx.fill();
    ctx.strokeStyle = '#080c14'; ctx.lineWidth = 1.5; ctx.stroke();
  }
}

const SIMPLE_ENGRAM_ACTIONS = {
  pin: ['inspector_pin', true],
  quarantine: ['inspector_quarantine', true],
  forget: ['inspector_forget', false],
  restore: ['inspector_restore', true],
};

async function runEngramCorrection(id) {
  const content = byId('editEngramContent').value.trim();
  if (!content) return;
  const reason = byId('editEngramReason').value.trim() || 'operator_correction';
  await apiFetch('/v1/engrams/' + encodeURIComponent(id), { method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ content, reason, actor: 'ui-operator' }) });
  await refreshAll(); await openInspectorDetail(id);
}

async function handleInspectorAction(btn) {
  const action = btn.getAttribute('data-action'), id = btn.getAttribute('data-id');
  if (action === 'close-detail') { byId('inspectorDetail').style.display = 'none'; return; }
  if (!id) return;
  if (SIMPLE_ENGRAM_ACTIONS[action]) {
    const [reason, reopen] = SIMPLE_ENGRAM_ACTIONS[action];
    await postJson('/v1/engrams/' + encodeURIComponent(id) + '/' + action, { actor: 'ui-operator', reason });
    await refreshAll(); if (reopen) await openInspectorDetail(id); return;
  }
  const map = {
    'hard-switch': () => hardSwitch(id, btn.getAttribute('data-target'), btn.getAttribute('data-quarantine') === 'true'),
    inspect: () => openInspectorDetail(id),
    'soft-delete': async () => { await apiFetch('/v1/engrams/' + encodeURIComponent(id) + '?actor=ui-operator&reason=inspector_soft_delete', { method: 'DELETE' }); byId('inspectorDetail').style.display = 'none'; await refreshAll(); },
    'save-correction': () => runEngramCorrection(id),
    'resolve-conflict': () => resolveConflictAction(btn, id),
    'rollback-migration': async () => { await postJson('/v1/migrate/jobs/' + encodeURIComponent(id) + '/rollback', { actor: 'ui-operator' }); await loadMigrationJobs(); await refreshAll(); },
  };
  if (map[action]) await map[action]();
}

async function resolveConflictAction(btn, id) {
  const cAction = btn.getAttribute('data-conflict-action');
  const box = byId('merge-text-' + id);
  const merged = cAction === 'merge' ? (box ? box.value.trim() : '') : null;
  if (cAction === 'merge' && !merged) { showToast('Enter merged synthesis text first.', true); return; }
  await postJson('/v1/contradictions/' + encodeURIComponent(id) + '/resolve', { action: cAction, winning_engram_id: btn.getAttribute('data-winner') || null, merged_content: merged, note: 'resolved_via_ui', actor: 'ui-operator' });
  await loadContradictions();
  await refreshAll();
}

document.addEventListener('click', (ev) => {
  const btn = ev.target.closest('button[data-action]');
  if (btn) handleInspectorAction(btn);
});

byId('swarmGraph').addEventListener('click', (ev) => {
  const rect = ev.target.getBoundingClientRect();
  const x = (ev.clientX - rect.left) * (ev.target.width / rect.width);
  const y = (ev.clientY - rect.top) * (ev.target.height / rect.height);
  const hit = graphNodes.find(n => Math.hypot(n.x - x, n.y - y) <= 14);
  if (!hit) return;
  setDom(byId('selectedNode'), tierBadgeEl(hit.tier), ' ', h('strong', null, 'Q=' + hit.q_value.toFixed(2)), ' · ' + hit.label + ' ',
    h('button', { class: 'sec', 'data-action': 'inspect', 'data-id': hit.id }, 'Inspect'), ' ',
    h('button', { class: 'sec', 'data-action': 'hard-switch', 'data-id': hit.id, 'data-target': 'perm', 'data-quarantine': 'false' }, 'Pin Perm'), ' ',
    h('button', { class: 'sec danger', 'data-action': 'hard-switch', 'data-id': hit.id, 'data-target': 'temp', 'data-quarantine': 'true' }, 'Quarantine'));
});

async function quickIngest() {
  const el = byId('ingestInput'), content = el.value.trim();
  if (!content) return;
  const tier = byId('ingestTier').value, srcId = byId('ingestSourceId').value.trim();
  const payload = { content, kind: 'fact', tier, privacy_tier: 'local_only', tags: [], importance: tier === 'perm' ? 10 : 6 };
  if (srcId) payload.provenance = { source_id: srcId, source_type: byId('ingestSourceType').value, author_agent: 'ui-operator' };
  await postJson('/v1/ingest', payload);
  el.value = ''; byId('ingestSourceId').value = '';
  refreshAll();
}

async function runRecall() {
  const q = byId('recallInput').value.trim();
  if (!q) return;
  const res = await postJson('/v1/recall', { query_id: '', query_text: q, desired_kind: null, tags: [], session_id: 'ui-console', caller_zone: 'local', sla: byId('slaSelect').value, top_k: 6, include_peers: byId('includePeersCheck').checked }).then(r => r.json());
  pulseIds = new Set(res.winners.map(w => w.engram_id));
  setTimeout(() => pulseIds.clear(), 4500);
  setDom(byId('recallResults'),
    h('div', null, 'Auction: ', h('strong', null, String(res.winners.length)), ' winners · woken=' + res.woken_local_actors + ' · peers=' + res.peers_queried + ' · ' + res.latency_ms.toFixed(2) + 'ms (' + res.index_strategy + ')'),
    res.federation_blocked_reason ? h('div', { style: 'margin-top:6px;padding:6px;background:rgba(245,158,11,0.12);border-radius:6px;color:#fbbf24;' }, res.federation_blocked_reason) : null,
    res.winners.map(w => h('div', { style: 'margin-top:6px;padding:7px;background:#0d1424;border-radius:6px;' },
      tierBadgeEl(w.tier), ' ', h('strong', null, 'bid=' + w.bid_score.toFixed(3)), ' (hop=' + w.hop_depth + ', origin=' + w.origin_node + '): ' + w.content,
      h('div', { class: 'muted mono', style: 'font-size:0.69rem;margin-top:3px;' }, w.provenance ? 'src=' + w.provenance.source_type + ':' + w.provenance.source_id + (w.provenance.location ? ' @ ' + w.provenance.location : '') + ' [' + w.provenance.verification_status + ']' : 'src=unknown'),
      w.score_breakdown?.explanation ? h('div', { class: 'muted mono', style: 'font-size:0.68rem;' }, w.score_breakdown.explanation) : null))
  );
  refreshAll();
}

async function hardSwitch(id, target, quarantine) {
  await postJson('/v1/engrams/' + encodeURIComponent(id) + '/hard-switch', { target, lock: target === 'perm', quarantine, reason: 'ui_hard_switch' });
  refreshAll();
}

async function triggerSleep() {
  const r = await apiFetch('/v1/sleep', { method: 'POST' });
  const feed = byId('eventFeed');
  if (!r.ok) { feed.prepend(h('div', { class: 'event-item threat' }, '[sleep] denied or failed (HTTP ' + r.status + ')')); return; }
  const res = await r.json();
  feed.prepend(h('div', { class: 'event-item reconfig' }, '[sleep] transitions=' + res.tier_transitions.length + ' consolidated=' + res.consolidated_procedural_cells + ' autophagy=' + res.archived_with_autophagy));
  refreshAll();
}
