function handleCanvasWheel(ev, canvas) {
  ev.preventDefault();
  const rect = canvas.getBoundingClientRect();
  const sx = ev.clientX - rect.left;
  const sy = ev.clientY - rect.top;
  const before = screen2Graph(sx, sy);
  const factor = ev.deltaY < 0 ? 1.13 : 1 / 1.13;
  cortex.cam.k = Math.max(0.08, Math.min(12, cortex.cam.k * factor));
  cortex.cam.x = sx - cortex.width * 0.5 - before.x * cortex.cam.k;
  cortex.cam.y = sy - cortex.height * 0.5 - before.y * cortex.cam.k;
  cortex.camTween = null;
  updateZoomLabel();
  cortex.needsRedraw = true;
  ensureCortexLoop();
}

function handleCanvasDown(ev, canvas) {
  const rect = canvas.getBoundingClientRect();
  const sx = ev.clientX - rect.left;
  const sy = ev.clientY - rect.top;
  const g = screen2Graph(sx, sy);
  const hit = quadtreeFindNearest(cortex.nodes, g.x, g.y, 14 / Math.max(0.5, cortex.cam.k));
  cortex.dragMoved = false;
  canvas.setPointerCapture(ev.pointerId);
  canvas.classList.add('dragging');
  if (hit) {
    cortex.dragNode = hit;
    hit.fx = hit.x; hit.fy = hit.y;
    cortex.alphaTarget = 0.25;
    cortex.alpha = Math.max(cortex.alpha, 0.35);
    ensureCortexLoop();
    return;
  }
  cortex.panning = true;
  cortex.panStart = { sx, sy, cx: cortex.cam.x, cy: cortex.cam.y };
}

function updateHoverTooltip(hit, sx, sy, canvas, tooltip) {
  if (hit !== cortex.hoveredNode) {
    cortex.hoveredNode = hit;
    canvas.classList.toggle('hover-node', Boolean(hit));
    cortex.needsRedraw = true;
    ensureCortexLoop();
  }
  if (!hit) { tooltip.style.display = 'none'; return; }
  tooltip.style.display = 'block';
  tooltip.style.left = Math.min(cortex.width - 270, sx + 14) + 'px';
  tooltip.style.top = Math.max(8, sy - 12) + 'px';
  const pinHint = (hit.pinned || hit.fx !== undefined)
    ? h('div', { class: 'muted mono', style: 'font-size:0.64rem;margin-top:2px;' }, 'PINNED')
    : null;
  setDom(tooltip,
    h('div', null, tierBadgeEl(nodeTier(hit)), ' ', h('span', { class: 'mono' }, 'Q=' + Number(hit.q_value || 0).toFixed(2) + ' · deg=' + (hit.degree || 0))),
    h('div', { style: 'margin-top:3px;font-weight:600;' }, hit.title || hit.id),
    pinHint
  );
}

function handleCanvasMove(ev, canvas, tooltip) {
  const rect = canvas.getBoundingClientRect();
  const sx = ev.clientX - rect.left;
  const sy = ev.clientY - rect.top;
  const g = screen2Graph(sx, sy);
  if (cortex.dragNode) {
    cortex.dragNode.fx = g.x; cortex.dragNode.fy = g.y;
    cortex.dragNode.x = g.x; cortex.dragNode.y = g.y;
    cortex.dragMoved = true;
    cortex.needsRedraw = true;
    ensureCortexLoop();
    return;
  }
  if (cortex.panning && cortex.panStart) {
    cortex.cam.x = cortex.panStart.cx + (sx - cortex.panStart.sx);
    cortex.cam.y = cortex.panStart.cy + (sy - cortex.panStart.sy);
    cortex.camTween = null;
    cortex.needsRedraw = true;
    ensureCortexLoop();
    return;
  }
  updateHoverTooltip(quadtreeFindNearest(cortex.nodes, g.x, g.y, 14 / Math.max(0.5, cortex.cam.k)), sx, sy, canvas, tooltip);
}

function handleCanvasUp(canvas) {
  canvas.classList.remove('dragging');
  if (cortex.dragNode) {
    const node = cortex.dragNode;
    cortex.dragNode = null;
    cortex.alphaTarget = 0;
    if (!cortex.dragMoved) selectCortexNode(node);
    else { node.pinned = true; showToast('Pinned "' + String(node.title || node.id).slice(0, 26) + '"'); }
    cortex.needsRedraw = true;
    ensureCortexLoop();
  }
  cortex.panning = false;
  cortex.panStart = null;
}

function handleCanvasDblClick(ev, canvas) {
  const rect = canvas.getBoundingClientRect();
  const g = screen2Graph(ev.clientX - rect.left, ev.clientY - rect.top);
  const hit = quadtreeFindNearest(cortex.nodes, g.x, g.y, 16 / Math.max(0.5, cortex.cam.k));
  if (!hit) { cortex.focusSet = null; fitCortexView(380); return; }
  const focus = new Set([hit.id]);
  for (const e1 of (cortex.adj.get(hit.id) || [])) {
    focus.add(e1.to);
    for (const e2 of (cortex.adj.get(e1.to) || [])) focus.add(e2.to);
  }
  cortex.focusSet = focus;
  selectCortexNode(hit);
  focusCortexNode(hit, 1.65, 420);
}

function bindCortexToolbar() {
  byId('btnCortexRecall').addEventListener('click', runCortexRecallWave);
  byId('cortexRecallInput').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') runCortexRecallWave(); });
  byId('btnCortexClearWave').addEventListener('click', clearCortexWave);
  byId('btnSyncBloodLayout').addEventListener('click', syncBloodLayout);
  byId('btnCortexReheat').addEventListener('click', () => { cortex.focusSet = null; cortex.alpha = 0.9; ensureCortexLoop(); });
  byId('btnCortexFit').addEventListener('click', () => fitCortexView(380));
  byId('btnCortexReload').addEventListener('click', () => loadCortexSnapshot(true));
  byId('btnCortexDiscoverBridges').addEventListener('click', async () => {
    await discoverSerendipity(true);
    if (cortex.bridges.length) showToast('Highlighted ' + cortex.bridges.length + ' Serendipity Bridge arc(s)');
    cortex.needsRedraw = true;
    ensureCortexLoop();
  });
  byId('btnCortexExportCanvas').addEventListener('click', downloadCanvasExport);
  byId('btnCortexExportBase').addEventListener('click', downloadBaseExport);
  byId('btnCloseDrawer').addEventListener('click', () => {
    byId('cortexDrawer').classList.remove('open');
    cortex.selectedNode = null;
    cortex.needsRedraw = true;
  });
}

function bindCortexFilters() {
  byId('cortexTierFilters').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-tier]');
    if (!btn) return;
    cortex.tierFilter = btn.getAttribute('data-tier');
    document.querySelectorAll('#cortexTierFilters .chip-btn').forEach(b => b.classList.toggle('active', b === btn));
    cortex.needsRedraw = true;
    ensureCortexLoop();
  });
  const toggles = [['chkCortexHulls', 'showHulls'], ['chkCortexPhotons', 'showPhotons'], ['chkCortexBridges', 'showBridges'], ['chkCortexLabels', 'showLabels']];
  for (const [id, key] of toggles) {
    byId(id).addEventListener('change', (ev) => { cortex[key] = ev.target.checked; cortex.needsRedraw = true; ensureCortexLoop(); });
  }
  byId('cortexAsOfSlider').addEventListener('input', (ev) => {
    const val = Number(ev.target.value);
    const label = byId('cortexAsOfLabel');
    if (val >= 100 || !cortex.timeRange.max) { cortex.asOfCutoff = null; label.textContent = 'now'; }
    else {
      const ts = Math.round(cortex.timeRange.min + ((cortex.timeRange.max - cortex.timeRange.min) * val) / 100);
      cortex.asOfCutoff = ts;
      label.textContent = new Date(ts * 1000).toISOString().slice(0, 10);
    }
    cortex.needsRedraw = true;
    ensureCortexLoop();
  });
}

function bindCortexEvents() {
  const canvas = byId('cortexCanvas');
  if (!canvas) return;
  const tooltip = byId('graphTooltip');
  if (typeof ResizeObserver !== 'undefined') new ResizeObserver(resizeCortexCanvas).observe(byId('cortexStageWrap'));
  else window.addEventListener('resize', resizeCortexCanvas);
  canvas.addEventListener('wheel', (ev) => handleCanvasWheel(ev, canvas), { passive: false });
  canvas.addEventListener('pointerdown', (ev) => handleCanvasDown(ev, canvas));
  canvas.addEventListener('pointermove', (ev) => handleCanvasMove(ev, canvas, tooltip));
  canvas.addEventListener('pointerup', () => handleCanvasUp(canvas));
  canvas.addEventListener('dblclick', (ev) => handleCanvasDblClick(ev, canvas));
  bindCortexToolbar();
  bindCortexFilters();
}

function computeWaveHops(hitIds) {
  const hop1Ids = new Set();
  const hop2Ids = new Set();
  const activeEdgeKeys = new Set();
  for (const id of hitIds) {
    for (const e1 of (cortex.adj.get(id) || [])) {
      activeEdgeKeys.add(id + '|' + e1.to);
      if (!hitIds.has(e1.to)) hop1Ids.add(e1.to);
      for (const e2 of (cortex.adj.get(e1.to) || [])) {
        if (hitIds.has(e2.to) || hop1Ids.has(e2.to)) activeEdgeKeys.add(e1.to + '|' + e2.to);
        else hop2Ids.add(e2.to);
      }
    }
  }
  return { hop1Ids, hop2Ids, activeEdgeKeys };
}

function renderWaveHits(hits, latencyMs, hop1Size, hop2Size) {
  byId('cortexActivationCard').style.display = 'block';
  byId('cortexWaveStats').textContent = fmtLatency(latencyMs) + ' · 1h:' + hop1Size + ' · 2h:' + hop2Size;
  const list = byId('cortexActivationList');
  if (!hits.length) { setDom(list, h('div', { class: 'muted small' }, 'No matches for this query.')); return; }
  setDom(list, hits.map((hitItem, idx) => h('div', { class: 'activation-item', 'data-jump-id': hitItem.engram_id },
    h('span', { style: 'min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' },
      h('strong', { style: 'color:#fbbf24;' }, '#' + (idx + 1)), ' ' + String(hitItem.content || hitItem.engram_id).slice(0, 52)
    ),
    h('span', { class: 'mono', style: 'color:#67e8f9;flex-shrink:0;' }, Number(hitItem.score || 0).toFixed(3))
  )));
  list.querySelectorAll('[data-jump-id]').forEach(el => {
    el.addEventListener('click', () => {
      const target = cortex.nodeById.get(el.getAttribute('data-jump-id'));
      if (target) { selectCortexNode(target); focusCortexNode(target, 1.85, 380); }
    });
  });
}

function injectWavePhotons(activeEdgeKeys) {
  seedPhotons();
  if (REDUCED_MOTION) return;
  for (const l of cortex.links) {
    const fwd = activeEdgeKeys.has(l.source + '|' + l.target);
    const rev = activeEdgeKeys.has(l.target + '|' + l.source);
    if (!fwd && !rev) continue;
    cortex.photons.push({ link: l, t: 0, speed: 0.014, isWave: true, color: '#22d3ee' });
    cortex.photons.push({ link: l, t: 0.5, speed: 0.014, isWave: true, color: '#fbbf24' });
  }
}

async function runCortexRecallWave() {
  const q = byId('cortexRecallInput').value.trim();
  if (!q) return;
  const resp = await postJson('/v1/recall/turbo', {
    query_text: q, top_k: 8, session_id: 'cortex-wave', tags: [], as_of: cortex.asOfCutoff,
    include_peers: false, fusion: 'rrf', rrf_k: 60, ppr_damping: 0.85, ppr_iterations: 20, min_score: 0.0, prefer_blood: true,
  });
  if (!resp.ok) { showToast('Turbo Recall failed: HTTP ' + resp.status, true); return; }
  const data = await resp.json(), hits = data.hits || [];
  const hitIds = new Set(hits.map(x => x.engram_id));
  const { hop1Ids, hop2Ids, activeEdgeKeys } = computeWaveHops(hitIds);
  const engine = data.engine || 'rust';
  cortex.activation = { active: true, hits, hitIds, hop1Ids, hop2Ids, activeEdgeKeys, waveStart: performance.now(), engine, latencyMs: data.latency_ms || 0 };
  injectWavePhotons(activeEdgeKeys);
  const tel = byId('cortexRecallTelemetry');
  tel.style.display = 'inline-block';
  tel.textContent = engine.toUpperCase() + ' · ' + fmtLatency(data.latency_ms) + ' · ' + hits.length + ' hits';
  tel.className = engineClass(engine);
  byId('btnCortexClearWave').style.display = 'inline-block';
  renderWaveHits(hits, data.latency_ms, hop1Ids.size, hop2Ids.size);
  const top = hits.length ? cortex.nodeById.get(hits[0].engram_id) : null;
  if (top) focusCortexNode(top, 1.35, 420);
  cortex.needsRedraw = true; ensureCortexLoop();
}

function clearCortexWave() {
  cortex.activation.active = false;
  cortex.activation.hitIds = new Set();
  cortex.activation.hop1Ids = new Set();
  cortex.activation.hop2Ids = new Set();
  cortex.activation.activeEdgeKeys = new Set();
  cortex.focusSet = null;
  byId('cortexActivationCard').style.display = 'none';
  byId('cortexRecallTelemetry').style.display = 'none';
  byId('btnCortexClearWave').style.display = 'none';
  seedPhotons();
  cortex.needsRedraw = true;
  ensureCortexLoop();
}

function extractWikilinks(text) {
  const out = new Set();
  const re = /\[\[([^\]|#]+)(?:[|#][^\]]*)?\]\]/g;
  let m;
  while ((m = re.exec(String(text || ''))) !== null) out.add(m[1].trim());
  return Array.from(out);
}

function jumpToNode(nodeId) {
  const n = cortex.nodeById.get(nodeId);
  if (n) { selectCortexNode(n); focusCortexNode(n, 1.65, 360); }
}

function jumpToWikilink(wlRaw) {
  const wl = wlRaw.toLowerCase();
  const match = cortex.nodes.find(n => String(n.title || '').toLowerCase().includes(wl) || String(n.vault_path || '').toLowerCase().includes(wl));
  if (match) { selectCortexNode(match); focusCortexNode(match, 1.65, 360); }
  else showToast('No loaded node matches [[' + wlRaw + ']]');
}

function bindDrawerActions(body, node) {
  body.querySelectorAll('[data-nb-id]').forEach(el => el.addEventListener('click', () => jumpToNode(el.getAttribute('data-nb-id'))));
  body.querySelectorAll('[data-wikilink]').forEach(el => el.addEventListener('click', () => jumpToWikilink(el.getAttribute('data-wikilink'))));
  const mutateAndRefresh = async (tier, quar) => {
    await hardSwitch(node.id, tier, quar);
    await loadCortexSnapshot(false);
    const refreshed = cortex.nodeById.get(node.id);
    if (refreshed) selectCortexNode(refreshed);
  };
  byId('drawerPinPos').addEventListener('click', () => {
    const pinned = node.fx !== undefined;
    node.fx = pinned ? undefined : node.x; node.fy = pinned ? undefined : node.y; node.pinned = !pinned;
    showToast(pinned ? 'Node position unpinned' : 'Node position pinned');
    selectCortexNode(node);
  });
  byId('drawerPinPerm').addEventListener('click', () => mutateAndRefresh('perm', false));
  byId('drawerPromoteLong').addEventListener('click', () => mutateAndRefresh('long', false));
  byId('drawerQuarantine').addEventListener('click', () => mutateAndRefresh('temp', true));
  byId('drawerInspectFull').addEventListener('click', () => { switchTab('overview'); openInspectorDetail(node.id); });
  byId('drawerFindBridges').addEventListener('click', async () => { await discoverSerendipity(true, [node.id]); showToast('Found ' + cortex.bridges.length + ' bridge(s) anchored on node'); });
}

function buildDrawerEdgeRows(node) {
  const incident = cortex.adj.get(node.id) || [];
  const rows = incident.length
    ? incident.slice(0, 14).map(it => h('div', { class: 'activation-item', 'data-nb-id': it.to },
        h('span', { style: 'min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' }, pillEl('', it.edge.edge_type, 'font-size:0.62rem;'), ' ' + String(cortex.nodeById.get(it.to)?.title || it.to).slice(0, 26)),
        h('span', { class: 'mono muted' }, Number(it.edge.weight || 0).toFixed(2))))
    : [h('span', { class: 'muted small' }, 'Isolated node — no edges yet.')];
  return h('div', null, h('div', { class: 'muted small', style: 'margin-bottom:4px;' }, 'Typed Edges (' + incident.length + ')'), h('div', { style: 'display:flex;flex-direction:column;gap:4px;max-height:140px;overflow-y:auto;' }, rows));
}

function buildDrawerButtons(node) {
  const pinned = node.fx !== undefined;
  return h('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;' },
    h('button', { class: 'sec', id: 'drawerPinPos' }, pinned ? 'Unpin Position' : 'Pin Position'),
    h('button', { class: 'sec', id: 'drawerPinPerm' }, 'Pin Perm'),
    h('button', { class: 'sec', id: 'drawerPromoteLong' }, 'Promote Long'),
    h('button', { class: 'sec danger', id: 'drawerQuarantine' }, 'Quarantine'),
    h('button', { class: 'sec', id: 'drawerInspectFull' }, 'Full History'),
    h('button', { class: 'sec cyan', id: 'drawerFindBridges' }, 'Find Bridges'));
}

function buildDrawerMetaBox(node) {
  const lines = [
    h('div', null, 'id: ' + node.id),
    h('div', null, 'kind: ' + (node.kind || 'fact') + ' · imp: ' + (node.importance ?? '-')),
    node.vault_path ? h('div', null, 'vault: ' + node.vault_path) : null,
    h('div', null, 'created: ' + fmtAgeDays(node.created_at) + ' ago'),
  ];
  return h('div', { class: 'side-box mono', style: 'font-size:0.68rem;' }, lines);
}

function buildDrawerChipSection(label, items, mkChip) {
  if (!items.length) return null;
  return h('div', null, h('div', { class: 'muted small', style: 'margin-bottom:4px;' }, label), items.map(mkChip));
}

function selectCortexNode(node) {
  cortex.selectedNode = node;
  byId('cortexDrawer').classList.add('open');
  byId('drawerTitle').textContent = node.title || node.id;
  setDom(byId('drawerBadges'), tierBadgeEl(nodeTier(node)), pillEl(statusClass(node.status), node.status || 'provisional'), pillEl('', node.privacy_tier || 'local_only'));
  const preview = node.content_preview || node.title || 'No preview available.';
  const wikilinks = extractWikilinks(preview);
  const body = byId('drawerBody');
  setDom(body,
    h('div', { class: 'drawer-kv' }, drawerStatEl('Q-Value', Number(node.q_value || 0).toFixed(3), 'color:#2dd4bf'), drawerStatEl('Accesses', String(node.access_count || 0)), drawerStatEl('Cluster', '#' + (node.cluster_id ?? 0), 'color:#fbbf24')),
    h('div', { class: 'side-box' }, h('div', { class: 'muted small', style: 'margin-bottom:4px;' }, 'Content Preview'), h('div', { style: 'line-height:1.45;word-break:break-word;' }, preview)),
    buildDrawerMetaBox(node),
    buildDrawerChipSection('Tags', node.tags || [], t => [pillEl('', '#' + t), ' ']),
    buildDrawerChipSection('Wikilinks', wikilinks, w => h('span', { class: 'drawer-link-chip', 'data-wikilink': w }, '[[' + w + ']]')),
    buildDrawerEdgeRows(node),
    buildDrawerButtons(node)
  );
  bindDrawerActions(body, node);
  cortex.needsRedraw = true; ensureCortexLoop();
}
