function inboxActionButtons(it) {
  if (it.status !== 'pending' && it.status !== 'snoozed') return null;
  const actions = it.allowed_actions || ['approve', 'promote', 'snooze', 'reject'];
  const mk = (act, label, cls, tier) => h('button', { class: cls, 'data-inbox-id': it.id, 'data-inbox-act': act, 'data-tier': tier || null }, label);
  return h('div', { style: 'display:flex;gap:5px;flex-wrap:wrap;' },
    actions.includes('promote') ? mk('promote', 'Promote Long', 'sec good', 'long') : null,
    actions.includes('approve') ? mk('approve', 'Approve', 'sec good') : null,
    actions.includes('snooze') ? mk('snooze', 'Defer 24h', 'sec') : null,
    actions.includes('reject') ? mk('reject', 'Reject', 'sec danger') : null,
    actions.includes('dismiss') ? mk('dismiss', 'Dismiss', 'sec') : null
  );
}

function buildInboxCard(it) {
  const isQuar = it.category === 'contradiction' || Boolean(it.payload && it.payload.quarantined);
  const conf = Math.round(Math.max(0, Math.min(1, it.confidence || 0)) * 100);
  const catCls = it.category === 'discovery' ? 'purple' : it.category === 'contradiction' ? 'danger' : 'cyan';
  const stCls = it.status === 'accepted' ? 'live' : it.status === 'rejected' ? 'danger' : 'warn';
  const engIds = it.engram_ids || [];
  return h('div', { class: 'inbox-card' + (isQuar ? ' quarantine-flag' : '') },
    h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;' },
      h('div', null, pillEl(catCls, it.category), ' ', pillEl(stCls, it.status), ' ', h('strong', { style: 'margin-left:5px;' }, it.title)),
      h('span', { class: 'mono small muted' }, 'conf ' + conf + '% · sha:' + String(it.evidence_sha256 || '').slice(0, 10))
    ),
    qbarEl(conf / 100, 'width:100%;height:4px;margin:6px 0;'),
    h('div', { class: 'small', style: 'line-height:1.42;color:#cbd5e1;' }, it.summary),
    h('div', { class: 'row', style: 'margin-top:8px;margin-bottom:0;justify-content:space-between;' },
      h('span', { class: 'mono muted small' }, 'engrams: ', engIds.length ? engIds.map(id => h('span', { class: 'drawer-link-chip', 'data-inbox-jump': id }, String(id).slice(0, 10))) : 'none'),
      inboxActionButtons(it)
    )
  );
}

function bindInboxCardActions(el) {
  el.querySelectorAll('[data-inbox-id]').forEach(btn => btn.addEventListener('click', () => {
    decideInboxItem(btn.getAttribute('data-inbox-id'), btn.getAttribute('data-inbox-act'), btn.getAttribute('data-tier') || undefined);
  }));
  el.querySelectorAll('[data-inbox-jump]').forEach(chip => chip.addEventListener('click', () => {
    const target = cortex.nodeById.get(chip.getAttribute('data-inbox-jump'));
    switchTab('cortex');
    if (target) { selectCortexNode(target); focusCortexNode(target, 1.75, 380); }
  }));
}

async function loadInboxTab() {
  const url = '/v1/inbox?category=' + encodeURIComponent(inboxCategory) + '&status=' + encodeURIComponent(byId('inboxStatusFilter').value) + '&limit=50';
  const data = await fetchJsonOr(url, null), el = byId('inboxList');
  if (!data) { setDom(el, h('div', { class: 'muted small' }, 'Review Inbox unavailable.')); refreshQuarantinePanel(); return; }
  const items = data.items || [], unread = data.unread ?? data.total ?? items.length;
  byId('statInbox').textContent = String(unread); byId('tabInboxBadge').textContent = String(unread);
  if (!items.length) setDom(el, h('div', { class: 'muted small' }, 'Review Inbox queue is clear for this filter.'));
  else setDom(el, items.map(buildInboxCard));
  bindInboxCardActions(el);
  refreshQuarantinePanel();
}

async function decideInboxItem(id, action, targetTier) {
  const payload = { action, reason: 'owner_' + action + '_via_cortex_ui' };
  if (action === 'snooze') payload.snooze_seconds = 86400;
  if (action === 'promote' && targetTier) payload.target_tier = targetTier;
  const resp = await postJson('/v1/inbox/' + encodeURIComponent(id) + '/decide', payload);
  if (!resp.ok) { showToast('Inbox decision HTTP ' + resp.status + ': ' + await resp.text(), true); return; }
  const res = await resp.json();
  showToast('Inbox item ' + res.new_status + ' (' + res.action + ')');
  await loadInboxTab();
  await loadCortexSnapshot(false);
}

function refreshQuarantinePanel() {
  const el = byId('quarantineList'), badge = byId('quarantineCountBadge');
  if (!el || !badge) return;
  const qNodes = cortex.nodes.filter(n => n.quarantined);
  badge.textContent = String(qNodes.length);
  if (!qNodes.length) { setDom(el, h('div', { class: 'muted small' }, 'Zero quarantined memories — Guard-Bee perimeter clean.')); return; }
  setDom(el, qNodes.map(n => h('div', { class: 'inbox-card quarantine-flag' },
    h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:6px;' }, tierBadgeEl('quarantined', 'QUARANTINED'), h('span', { class: 'mono muted small' }, String(n.id).slice(0, 12))),
    h('div', { class: 'small', style: 'margin-top:5px;' }, String(n.content_preview || n.title || '').slice(0, 180)),
    h('div', { class: 'row', style: 'margin-top:7px;margin-bottom:0;' }, h('button', { class: 'sec good', 'data-quar-restore': n.id }, 'Restore'), h('button', { class: 'sec', 'data-quar-inspect': n.id }, 'Inspect'))
  )));
  el.querySelectorAll('[data-quar-restore]').forEach(btn => btn.addEventListener('click', async () => {
    await postJson('/v1/engrams/' + encodeURIComponent(btn.getAttribute('data-quar-restore')) + '/restore', { actor: 'ui-operator', reason: 'cortex_quarantine_restore' });
    await loadCortexSnapshot(false);
    await loadInboxTab();
    showToast('Memory restored from quarantine');
  }));
  el.querySelectorAll('[data-quar-inspect]').forEach(btn => btn.addEventListener('click', () => {
    switchTab('overview');
    openInspectorDetail(btn.getAttribute('data-quar-inspect'));
  }));
}

function bindInboxEvents() {
  byId('inboxStatusFilter').addEventListener('change', loadInboxTab);
  byId('btnInboxRefresh').addEventListener('click', loadInboxTab);
  byId('inboxCategoryFilters').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-cat]');
    if (!btn) return;
    inboxCategory = btn.getAttribute('data-cat');
    document.querySelectorAll('#inboxCategoryFilters .chip-btn').forEach(b => b.classList.toggle('active', b === btn));
    loadInboxTab();
  });
}

function renderBloodStatsGrid(s) {
  return h('div', { class: 'grid', style: 'margin-bottom:0;grid-template-columns:repeat(3,1fr);' },
    drawerStatEl('Requests', String(s.requests ?? 0)), drawerStatEl('Reranks', String(s.reranks ?? 0)),
    drawerStatEl('Layouts', String(s.layouts ?? 0)), drawerStatEl('Hamming', String(s.batch_hamming ?? 0)),
    drawerStatEl('Cosine i8', String(s.batch_cosine_i8 ?? 0)), drawerStatEl('Avg RPC', fmtLatency(s.avg_latency_ms || 0), 'color:#fbbf24')
  );
}

function isBloodActive(backend) {
  return String(backend || '').toLowerCase().startsWith('blood');
}

function renderBloodPanel(panel, st) {
  const isBlood = isBloodActive(st.active_backend);
  const sha = String(st.accelerator_sha256 || 'n/a').slice(0, 24) + '...';
  setDom(panel,
    h('div', { class: 'row', style: 'margin-bottom:8px;' }, pillEl(isBlood ? 'blood' : 'cyan', 'backend: ' + st.active_backend), pillEl('live', 'self-test: ' + (st.self_test_passed ? 'PASS' : 'FAIL')), pillEl('', st.protocol || 'ndjson-v1')),
    h('div', { class: 'side-box mono small', style: 'line-height:1.6;' },
      h('div', null, 'engine: ' + st.engine + ' v' + st.engine_version),
      h('div', null, 'compiler: ' + (st.blood_compiler_version || 'unknown')),
      h('div', null, 'sha256: ' + sha),
      st.fallback_reason ? h('div', { style: 'color:#fbbf24;' }, 'fallback: ' + st.fallback_reason) : null),
    h('div', { style: 'display:flex;gap:4px;flex-wrap:wrap;margin:8px 0;' }, (st.capabilities || []).map(c => pillEl('cyan', c))),
    renderBloodStatsGrid(st.stats || {})
  );
}

async function refreshBloodStatus() {
  const resp = await apiFetch('/v1/blood/status').catch(() => null);
  const badge = byId('bloodBadge'), panel = byId('bloodTelemetryPanel');
  if (!resp || !resp.ok) {
    if (badge) { badge.textContent = 'BLOOD: rust-fallback'; badge.className = 'pill'; }
    if (panel) setDom(panel, h('div', { class: 'muted small' }, 'Blood status endpoint unavailable (running Rust core).'));
    return;
  }
  const st = await resp.json();
  const isBlood = isBloodActive(st.active_backend);
  const modeTag = st.active_backend === 'blood_ffi' ? 'FFI' : 'ACTIVE';
  const lat = st.stats?.avg_latency_ms || 0;
  if (badge) {
    badge.textContent = isBlood ? 'BLOOD: ' + modeTag + (lat > 0 ? ' (' + fmtLatency(lat) + ')' : '') : 'BLOOD: RUST FALLBACK';
    badge.className = isBlood ? 'pill blood' : 'pill cyan';
  }
  if (panel) renderBloodPanel(panel, st);
}

function buildLabBreakdownLegend(c, rk) {
  const f = (v) => Number(v || 0).toFixed(3);
  return h('div', { class: 'mono muted', style: 'font-size:0.65rem;display:flex;gap:8px;flex-wrap:wrap;' },
    msgSpan('#22d3ee', 'vec:' + f(c.vector) + ' (#' + (rk.vector ?? '-') + ')'),
    msgSpan('#f59e0b', 'bm25:' + f(c.bm25) + ' (#' + (rk.bm25 ?? '-') + ')'),
    msgSpan('#a855f7', 'ppr:' + f(c.graph_ppr) + ' (#' + (rk.graph_ppr ?? '-') + ')'),
    msgSpan('#22c55e', 'rec:' + f(c.recency)), msgSpan('#38bdf8', 'q:' + f(c.q_utility)));
}

function buildLabHitCard(item, idx) {
  const c = item.contributions || {};
  const vals = [c.vector || 0, c.bm25 || 0, c.graph_ppr || 0, c.recency || 0, c.q_utility || 0];
  const sum = Math.max(0.0001, vals.reduce((a, b) => a + b, 0));
  const segs = ['seg-vec', 'seg-bm25', 'seg-ppr', 'seg-rec', 'seg-q'].map((cls, i) => h('span', { class: cls, style: 'width:' + Math.max(0, Math.round((vals[i] / sum) * 100)) + '%' }));
  return h('div', { class: 'inbox-card', style: 'padding:9px 11px;' },
    h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;' },
      h('div', null, h('strong', { style: 'color:#fbbf24;' }, '#' + (idx + 1)), ' ', tierBadgeEl(item.tier), ' ', h('span', { class: 'mono small muted' }, 'id=' + String(item.engram_id).slice(0, 12))),
      h('span', { class: 'mono', style: 'color:#67e8f9;font-weight:700;' }, 'score=' + Number(item.score || 0).toFixed(4))),
    h('div', { class: 'small', style: 'margin:4px 0;' }, String(item.content || '').slice(0, 180)),
    h('div', { class: 'score-bar-stack', title: 'Vector / BM25 / PPR / Recency / Q-Utility' }, segs),
    buildLabBreakdownLegend(c, item.ranks || {})
  );
}

function renderLabTelemetry(data) {
  const eng = String(data.engine || 'rust'), badge = byId('labEngineBadge');
  badge.textContent = eng.toUpperCase() + ' · ' + fmtLatency(data.latency_ms);
  badge.className = engineClass(eng);
  const ce = data.candidates_evaluated || {}, strip = byId('labTelemetryStrip');
  strip.style.display = 'grid';
  setDom(strip, drawerStatEl('Engine', eng.toUpperCase(), 'color:#fbbf24'), drawerStatEl('Latency', fmtLatency(data.latency_ms), 'color:#22d3ee'),
    drawerStatEl('FTS5 BM25', String(ce.fts5_bm25 ?? 0)), drawerStatEl('HNSW Vec', String(ce.hnsw_vector ?? 0)),
    drawerStatEl('PPR Exp', String(ce.ppr_expanded ?? 0)), drawerStatEl('Union', String(ce.union_total ?? 0)));
}

async function runLabRecall() {
  const q = byId('labQueryInput').value.trim();
  if (!q) return;
  const resp = await postJson('/v1/recall/turbo', {
    query_text: q, top_k: Number(byId('labTopK').value) || 10, session_id: 'recall-lab',
    tags: [], as_of: null, include_peers: false, fusion: byId('labFusionSelect').value,
    rrf_k: 60, ppr_damping: 0.85, ppr_iterations: 20, min_score: 0.0, prefer_blood: byId('labPreferBlood').checked,
    weights: { vector: Number(byId('wVec').value) / 100, bm25: Number(byId('wBm25').value) / 100, graph_ppr: Number(byId('wPpr').value) / 100, q_utility: Number(byId('wQ').value) / 100, recency: Number(byId('wRec').value) / 100 },
  });
  const container = byId('labHitsContainer');
  if (!resp.ok) { setDom(container, h('div', { class: 'muted small' }, 'Turbo Recall HTTP ' + resp.status + ': ' + await resp.text())); return; }
  const data = await resp.json(), hits = data.hits || [];
  renderLabTelemetry(data);
  setDom(container, hits.length ? hits.map(buildLabHitCard) : h('div', { class: 'muted small' }, 'No hits returned.'));
}

async function loadSerendipity() {
  const resp = await apiFetch('/v1/serendipity?mode=all&limit=12&min_score=0.35').catch(() => null);
  if (!resp || !resp.ok) return;
  serendipityBridges = (await resp.json()).bridges || [];
  cortex.bridges = serendipityBridges;
  renderSerendipityCards();
}

async function discoverSerendipity(silentToast = false, anchorIds = []) {
  const resp = await postJson('/v1/serendipity', { anchor_ids: anchorIds, limit: 12, min_bridge_distance: 2, enqueue_to_inbox: false }).catch(() => null);
  if (!resp || !resp.ok) { if (!silentToast) showToast('Serendipity HTTP ' + (resp ? resp.status : 'offline'), true); return; }
  serendipityBridges = (await resp.json()).bridges || [];
  cortex.bridges = serendipityBridges;
  renderSerendipityCards();
  cortex.needsRedraw = true;
  ensureCortexLoop();
}

function buildBridgeHeader(b) {
  const pair = 'C#' + (b.source_cluster ?? '?') + ' ↔ C#' + (b.target_cluster ?? '?');
  const dist = 'dist ' + (b.graph_distance ?? '-');
  return h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;' },
    h('div', null, pillEl('purple', b.mode || 'bridge'), ' ', pillEl('cyan', pair), ' ', pillEl('warn', dist)),
    h('span', { class: 'mono', style: 'color:#fcd34d;font-weight:700;' }, 'score=' + Number(b.score || 0).toFixed(3)));
}

function buildSerendipityCard(b, idx) {
  const limitText = (b.limitations || [])[0] || 'Static discovery — unverified compatibility.';
  const quotes = (b.evidence || []).map(ev => h('div', { class: 'quote-box' },
    h('span', { class: 'mono muted' }, String(ev.engram_id).slice(0, 10) + ' [' + ev.tier + ']: '), String(ev.quote || '').slice(0, 160)));
  return h('div', { class: 'bridge-card' }, buildBridgeHeader(b),
    h('div', { style: 'font-weight:700;margin-top:5px;font-size:0.8rem;' }, b.title),
    h('div', { class: 'small muted', style: 'margin-top:2px;' }, b.why_now || b.summary),
    h('div', { style: 'margin-top:5px;display:flex;gap:4px;flex-wrap:wrap;' }, (b.shared_terms || []).map(t => pillEl('', t))), quotes,
    h('div', { class: 'row', style: 'margin-top:7px;margin-bottom:0;justify-content:space-between;' },
      h('span', { class: 'muted', style: 'font-size:0.65rem;' }, limitText),
      h('button', { class: 'sec cyan', 'data-bridge-idx': String(idx) }, 'View in Graph')));
}

function jumpToBridge(idx) {
  const br = serendipityBridges[idx];
  if (!br || !(br.evidence || []).length) return;
  cortex.bridges = [br, ...serendipityBridges.filter(x => x.id !== br.id)];
  cortex.showBridges = true; byId('chkCortexBridges').checked = true;
  switchTab('cortex');
  const target = cortex.nodeById.get(br.evidence[0].engram_id);
  if (target) { selectCortexNode(target); focusCortexNode(target, 1.3, 420); }
}

function renderSerendipityCards() {
  const el = byId('serendipityList');
  if (!el) return;
  if (!serendipityBridges.length) { setDom(el, h('div', { class: 'muted small' }, 'No cross-cluster bridges discovered yet. Add more memories across clusters or click "Discover Bridges".')); return; }
  setDom(el, serendipityBridges.map(buildSerendipityCard));
  el.querySelectorAll('[data-bridge-idx]').forEach(btn => btn.addEventListener('click', () => jumpToBridge(Number(btn.getAttribute('data-bridge-idx')))));
}

async function runVaultSync() {
  const vaultPath = byId('vaultPathInput').value.trim(), out = byId('vaultSyncResult');
  if (!vaultPath) { out.textContent = 'Enter a vault path under --import-dir.'; return; }
  const resp = await postJson('/v1/vault/sync', {
    vault_path: vaultPath, direction: byId('vaultDirection').value, dry_run: byId('vaultDryRun').checked,
    emit_canvas: byId('vaultEmitCanvas').checked, emit_bases: byId('vaultEmitBases').checked,
    mirror_typed_edges_as_wikilinks: byId('vaultMirrorEdges').checked, default_privacy_tier: 'local_only', preserve_foreign_frontmatter: true,
  });
  if (!resp.ok) { setDom(out, msgSpan('#f87171', 'Sync HTTP ' + resp.status + ': ' + await resp.text())); return; }
  const r = await resp.json();
  setDom(out, h('div', { class: 'event-item ok' },
    h('strong', null, (r.dry_run ? 'DRY-RUN' : 'SYNCED') + ' (' + r.direction + ')'),
    ' · in=' + r.imported_notes + ' out=' + r.exported_notes + ' upd=' + r.updated_notes + ' skip=' + r.skipped_unchanged, h('br'),
    'wikilinks: ' + r.wikilinks_resolved + ' resolved / ' + r.wikilinks_unresolved + ' unresolved · mirrored=' + r.edges_mirrored + ' · redacted=' + r.credentials_redacted,
    r.canvas_written ? [h('br'), 'canvas: ' + r.canvas_written] : null,
    r.bases_written ? ' · bases: ' + r.bases_written : null
  ));
  await loadCortexSnapshot(false);
}

function loadRecallLabTab() { refreshBloodStatus(); loadSerendipity(); }

function bindRecallLabEvents() {
  for (const [id, vid] of [['wVec', 'wVecV'], ['wBm25', 'wBm25V'], ['wPpr', 'wPprV'], ['wQ', 'wQV'], ['wRec', 'wRecV']]) {
    byId(id).addEventListener('input', (ev) => { byId(vid).textContent = (Number(ev.target.value) / 100).toFixed(2); });
  }
  byId('btnLabRecall').addEventListener('click', runLabRecall);
  byId('labQueryInput').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') runLabRecall(); });
  byId('btnRefreshBlood').addEventListener('click', refreshBloodStatus);
  byId('btnSerendipityRefresh').addEventListener('click', loadSerendipity);
  byId('btnSerendipityDiscover').addEventListener('click', () => discoverSerendipity(false));
  byId('btnVaultSync').addEventListener('click', runVaultSync);
}
