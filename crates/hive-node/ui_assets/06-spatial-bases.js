const spatial = {
  canvas: { nodes: [], edges: [] },
  pan: { x: 40, y: 40, k: 0.9 },
  dragCard: null, panning: false, start: null,
};

function resolveJcColor(c) {
  if (!c) return null;
  if (JC_COLOR_MAP[c]) return JC_COLOR_MAP[c];
  return /^#[0-9a-fA-F]{6}$/.test(c) ? c : null;
}

function applyCanvasEnvelope(env, badge) {
  const val = env.validation || {}, ok = val.valid !== false;
  spatial.canvas = env.canvas || { nodes: [], edges: [] };
  badge.textContent = ok ? 'spec: jsoncanvas-1.0 ✓' : 'spec: warnings';
  badge.className = ok ? 'pill live' : 'pill warn';
  const edgesLen = (spatial.canvas.edges || []).length;
  byId('canvasStats').textContent = (val.group_count ?? 0) + ' groups · ' + spatial.canvas.nodes.length + ' nodes · ' + edgesLen + ' edges';
  renderSpatialBoard(); fitSpatialBoard();
}

async function loadSpatialCanvas() {
  const url = '/v1/vault/canvas?group_by=' + encodeURIComponent(byId('canvasGroupBy').value) + '&limit=200&include_edges=true&format=envelope';
  const resp = await apiFetch(url).catch(() => null), badge = byId('canvasValidationBadge');
  if (!resp || !resp.ok) { badge.textContent = resp ? 'HTTP ' + resp.status : 'offline'; badge.className = 'pill warn'; return; }
  applyCanvasEnvelope(await resp.json(), badge);
}

function applySpatialTransform() {
  const world = byId('spatialWorld');
  if (world) world.style.transform = 'translate(' + spatial.pan.x + 'px, ' + spatial.pan.y + 'px) scale(' + spatial.pan.k + ')';
}

function fitSpatialBoard() {
  const stage = byId('spatialStage');
  const nodes = spatial.canvas.nodes || [];
  if (!stage || !nodes.length) return;
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const n of nodes) {
    minX = Math.min(minX, n.x); minY = Math.min(minY, n.y);
    maxX = Math.max(maxX, n.x + (n.width || 240)); maxY = Math.max(maxY, n.y + (n.height || 140));
  }
  const rect = stage.getBoundingClientRect();
  const w = Math.max(400, rect.width), hgt = Math.max(300, rect.height), pad = 42;
  const k = Math.max(0.22, Math.min(1.25, Math.min((w - pad * 2) / Math.max(100, maxX - minX), (hgt - pad * 2) / Math.max(100, maxY - minY))));
  spatial.pan = { k, x: (w - (maxX - minX) * k) * 0.5 - minX * k, y: (hgt - (maxY - minY) * k) * 0.5 - minY * k };
  applySpatialTransform();
}

function edgeAnchor(node, side) {
  const x = node.x, y = node.y, w = node.width || 240, hgt = node.height || 140;
  if (side === 'top') return { x: x + w * 0.5, y };
  if (side === 'bottom') return { x: x + w * 0.5, y: y + hgt };
  if (side === 'left') return { x, y: y + hgt * 0.5 };
  return { x: x + w, y: y + hgt * 0.5 };
}

function renderSpatialEdges() {
  const svg = byId('spatialEdgesSvg');
  if (!svg) return;
  const byIdMap = new Map((spatial.canvas.nodes || []).map(n => [n.id, n]));
  const off = 4000;
  const frag = document.createDocumentFragment();
  frag.appendChild(svgEl('defs', null, svgEl('marker', { id: 'jcArrow', markerWidth: 10, markerHeight: 7, refX: 8, refY: 3.5, orient: 'auto' }, svgEl('polygon', { points: '0 0, 10 3.5, 0 7', fill: '#67e8f9' }))));
  for (const e of (spatial.canvas.edges || [])) {
    const fn = byIdMap.get(e.fromNode), tn = byIdMap.get(e.toNode);
    if (!fn || !tn) continue;
    const p1 = edgeAnchor(fn, e.fromSide || 'right'), p2 = edgeAnchor(tn, e.toSide || 'left');
    const mx = (p1.x + p2.x) * 0.5;
    const d = 'M ' + (p1.x + off) + ' ' + (p1.y + off) + ' C ' + (mx + off) + ' ' + (p1.y + off) + ', ' + (mx + off) + ' ' + (p2.y + off) + ', ' + (p2.x + off) + ' ' + (p2.y + off);
    frag.appendChild(svgEl('path', { d, fill: 'none', stroke: resolveJcColor(e.color) || 'rgba(103,232,249,0.58)', 'stroke-width': 2, 'marker-end': 'url(#jcArrow)' }));
    if (e.label) frag.appendChild(svgEl('text', { x: mx + off, y: (p1.y + p2.y) * 0.5 + off - 6, fill: '#cbd5e1', 'font-size': 11, 'font-family': 'ui-monospace, monospace', 'text-anchor': 'middle' }, e.label));
  }
  svg.replaceChildren(frag);
}

function createJcGroupEl(n) {
  const col = resolveJcColor(n.color);
  const el = h('div', { class: 'jc-group', style: 'left:' + n.x + 'px;top:' + n.y + 'px;width:' + n.width + 'px;height:' + n.height + 'px;' });
  if (col) { el.style.borderColor = col + '88'; el.style.background = col + '12'; }
  if (n.label) {
    const lbl = h('div', { class: 'jc-group-label' }, n.label);
    if (col) lbl.style.color = col;
    el.appendChild(lbl);
  }
  return el;
}

function jcCardContent(n) {
  if (n.type === 'link') {
    const clean = safeHref(n.url);
    return clean ? h('a', { href: clean, target: '_blank', rel: 'noopener noreferrer', style: 'color:#67e8f9;' }, clean) : String(n.url || '');
  }
  return n.type === 'file' ? (n.file || '') : (n.text || '');
}

function createJcCardEl(n) {
  const col = resolveJcColor(n.color);
  const typeLabel = n.type === 'file' ? 'NOTE · ' + (n.file || '') : (n.type === 'link' ? 'LINK' : 'TEXT CARD');
  const borderCss = col ? 'border-top:3px solid ' + col + ';' : '';
  const posCss = 'left:' + n.x + 'px;top:' + n.y + 'px;width:' + (n.width || 280) + 'px;height:' + (n.height || 140) + 'px;';
  return h('div', { class: 'jc-card', 'data-node-id': n.id, style: posCss + borderCss },
    h('div', { class: 'jc-card-type' }, typeLabel),
    h('div', { class: 'jc-card-body' }, jcCardContent(n))
  );
}

function renderSpatialBoard() {
  const gLayer = byId('spatialGroupsLayer'), cLayer = byId('spatialCardsLayer');
  if (!gLayer || !cLayer) return;
  gLayer.replaceChildren();
  cLayer.replaceChildren();
  for (const n of (spatial.canvas.nodes || [])) {
    if (n.type === 'group') gLayer.appendChild(createJcGroupEl(n));
    else cLayer.appendChild(createJcCardEl(n));
  }
  renderSpatialEdges();
}

async function importSpatialCanvas() {
  const msg = byId('canvasImportMsg');
  let parsed;
  try { parsed = JSON.parse(byId('canvasImportInput').value); }
  catch { msg.textContent = 'Invalid JSON'; msg.style.color = '#f87171'; return; }
  const resp = await postJson('/v1/vault/canvas', { canvas: parsed, import_text_nodes: true, import_edges: true });
  if (!resp.ok) { msg.textContent = 'HTTP ' + resp.status + ': ' + await resp.text(); msg.style.color = '#f87171'; return; }
  const res = await resp.json();
  msg.textContent = 'Imported ' + res.imported_nodes + ' nodes, ' + res.imported_edges + ' edges.';
  msg.style.color = '#4ade80';
  await loadCortexSnapshot(false);
  await loadSpatialCanvas();
}

function addSpatialNoteCard() {
  const id = Array.from(crypto.getRandomValues(new Uint8Array(8))).map(b => b.toString(16).padStart(2, '0')).join('');
  spatial.canvas.nodes.push({
    id, type: 'text',
    x: Math.round((-spatial.pan.x / spatial.pan.k + 120) / 10) * 10,
    y: Math.round((-spatial.pan.y / spatial.pan.k + 80) / 10) * 10,
    width: 280, height: 130, color: '3',
    text: 'New Hive Mind Cortex note card — click Import .canvas to save to memory.',
  });
  renderSpatialBoard();
}

function bindSpatialCanvasEvents() {
  const stage = byId('spatialStage');
  if (!stage) return;
  stage.addEventListener('pointerdown', (ev) => {
    const cardEl = ev.target.closest('.jc-card');
    if (cardEl) {
      const node = (spatial.canvas.nodes || []).find(n => n.id === cardEl.dataset.nodeId);
      if (node) { spatial.dragCard = { el: cardEl, node, sx: ev.clientX, sy: ev.clientY, ox: node.x, oy: node.y }; stage.setPointerCapture(ev.pointerId); }
      return;
    }
    spatial.panning = true;
    spatial.start = { sx: ev.clientX, sy: ev.clientY, px: spatial.pan.x, py: spatial.pan.y };
    stage.classList.add('panning');
    stage.setPointerCapture(ev.pointerId);
  });
  stage.addEventListener('pointermove', (ev) => {
    if (spatial.dragCard) {
      const d = spatial.dragCard;
      d.node.x = Math.round((d.ox + (ev.clientX - d.sx) / spatial.pan.k) / 10) * 10;
      d.node.y = Math.round((d.oy + (ev.clientY - d.sy) / spatial.pan.k) / 10) * 10;
      d.el.style.left = d.node.x + 'px'; d.el.style.top = d.node.y + 'px';
      renderSpatialEdges();
      return;
    }
    if (spatial.panning && spatial.start) {
      spatial.pan.x = spatial.start.px + (ev.clientX - spatial.start.sx);
      spatial.pan.y = spatial.start.py + (ev.clientY - spatial.start.sy);
      applySpatialTransform();
    }
  });
  stage.addEventListener('pointerup', () => { spatial.dragCard = null; spatial.panning = false; stage.classList.remove('panning'); });
  stage.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    spatial.pan.k = Math.max(0.2, Math.min(2.2, spatial.pan.k * (ev.deltaY < 0 ? 1.12 : 1 / 1.12)));
    applySpatialTransform();
  }, { passive: false });
  byId('canvasGroupBy').addEventListener('change', loadSpatialCanvas);
  byId('btnCanvasReload').addEventListener('click', loadSpatialCanvas);
  byId('btnCanvasFit').addEventListener('click', fitSpatialBoard);
  byId('btnCanvasDownload').addEventListener('click', () => { downloadBlob(JSON.stringify(spatial.canvas, null, 2), 'HiveCortex.canvas', 'application/json'); showToast('Downloaded HiveCortex.canvas'); });
  byId('btnCanvasAddNote').addEventListener('click', addSpatialNoteCard);
  byId('btnCanvasImport').addEventListener('click', () => {
    const box = byId('canvasImportBox');
    box.style.display = box.style.display === 'none' ? 'block' : 'none';
    byId('canvasImportInput').value = JSON.stringify(spatial.canvas, null, 2);
  });
  byId('btnCanvasCancelImport').addEventListener('click', () => { byId('canvasImportBox').style.display = 'none'; });
  byId('btnCanvasDoImport').addEventListener('click', importSpatialCanvas);
}

async function downloadCanvasExport() {
  const resp = await apiFetch('/v1/vault/canvas?group_by=tier&limit=500&format=json');
  if (!resp.ok) { showToast('Canvas export HTTP ' + resp.status, true); return; }
  downloadBlob(await resp.text(), 'HiveCortex.canvas', 'application/json');
  showToast('Downloaded HiveCortex.canvas');
}

const basesState = { yaml: '', filename: 'HiveCortex.base', views: [], sortKey: 'q_value', sortDir: 'DESC', viewMode: 'table' };

async function loadBasesExplorer() {
  const preset = byId('basesPreset').value;
  const resp = await apiFetch('/v1/vault/bases?preset=' + encodeURIComponent(preset) + '&format=envelope').catch(() => null);
  if (resp && resp.ok) {
    const data = await resp.json();
    basesState.yaml = data.yaml || '';
    basesState.filename = data.filename || 'HiveCortex.base';
    basesState.views = data.views || [];
    byId('basesSpecBadge').textContent = (data.spec || 'obsidian-bases-1.0') + ' ✓';
    byId('basesYamlPreview').textContent = basesState.yaml || '(empty)';
    setDom(byId('basesViewsStrip'), basesState.views.map(v => pillEl('cyan', v)));
  }
  if (!cortex.nodes.length) await loadCortexSnapshot(false);
  renderBasesData();
}

function matchesBasesRow(n, q, tier) {
  if (tier === 'quarantined') return Boolean(n.quarantined);
  if (tier !== 'all' && n.tier !== tier) return false;
  if (!q) return true;
  const hay = [n.title, n.content_preview, n.tier, n.kind, n.vault_path].concat(n.tags || []).join(' ').toLowerCase();
  return hay.includes(q);
}

function filterAndSortBases() {
  const q = byId('basesFilterInput').value.trim().toLowerCase(), tier = byId('basesTierFilter').value;
  const rows = cortex.nodes.filter(n => matchesBasesRow(n, q, tier));
  const sk = basesState.sortKey, mul = basesState.sortDir === 'ASC' ? 1 : -1;
  rows.sort((a, b) => {
    const va = a[sk] ?? '', vb = b[sk] ?? '';
    return (typeof va === 'number' && typeof vb === 'number') ? (va - vb) * mul : String(va).localeCompare(String(vb)) * mul;
  });
  return rows;
}

function buildBasesRow(n) {
  return h('tr', null,
    h('td', null, h('strong', null, String(n.title || n.id).slice(0, 56)), h('div', { class: 'muted mono small' }, n.vault_path || n.id.slice(0, 12))),
    h('td', null, tierBadgeEl(nodeTier(n))),
    h('td', null, pillEl(statusClass(n.status), n.status || 'provisional')),
    h('td', { class: 'mono' }, qbarEl(n.q_value), Number(n.q_value || 0).toFixed(3)),
    h('td', { class: 'mono' }, String(n.access_count || 0)),
    h('td', { class: 'mono' }, '#' + (n.cluster_id ?? 0)),
    h('td', { class: 'mono' }, fmtAgeDays(n.created_at)),
    h('td', null, (n.tags || []).slice(0, 4).map(t => [pillEl('', '#' + t), ' ']))
  );
}

function buildKanbanCol(rows, tier) {
  const cols = rows.filter(n => tier === 'quarantined' ? n.quarantined : (!n.quarantined && n.tier === tier));
  const cards = cols.length
    ? cols.slice(0, 30).map(n => h('div', { class: 'kanban-item' },
        h('div', { style: 'font-weight:600;margin-bottom:3px;' }, String(n.title || n.id).slice(0, 48)),
        h('div', { class: 'mono muted', style: 'font-size:0.66rem;' }, 'Q=' + Number(n.q_value || 0).toFixed(2) + ' · acc=' + (n.access_count || 0) + ' · c#' + (n.cluster_id ?? 0))))
    : h('div', { class: 'muted small' }, 'Empty');
  return h('div', { class: 'kanban-col' }, h('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;' }, tierBadgeEl(tier, tier.toUpperCase()), pillEl('', String(cols.length))), cards);
}

function renderBasesData() {
  const rows = filterAndSortBases();
  byId('basesCountBadge').textContent = rows.length + ' rows';
  const tbody = byId('basesRows');
  if (!rows.length) setDom(tbody, h('tr', null, h('td', { colspan: '8', class: 'muted' }, 'No engrams match current Bases filter.')));
  else setDom(tbody, rows.slice(0, 200).map(buildBasesRow));
  setDom(byId('basesKanbanWrap'), ['perm', 'long', 'medium', 'short', 'temp', 'quarantined'].map(t => buildKanbanCol(rows, t)));
}

async function downloadBaseExport() {
  if (!basesState.yaml) {
    const resp = await apiFetch('/v1/vault/bases?preset=all&format=yaml');
    if (!resp.ok) { showToast('Bases export HTTP ' + resp.status, true); return; }
    basesState.yaml = await resp.text();
  }
  downloadBlob(basesState.yaml, basesState.filename || 'HiveCortex.base', 'text/yaml');
  showToast('Downloaded ' + (basesState.filename || 'HiveCortex.base'));
}

function setBasesViewMode(mode) {
  basesState.viewMode = mode;
  byId('basesTableWrap').style.display = mode === 'table' ? 'block' : 'none';
  byId('basesKanbanWrap').style.display = mode === 'kanban' ? 'grid' : 'none';
  byId('btnBasesViewTable').classList.toggle('active-toggle', mode === 'table');
  byId('btnBasesViewKanban').classList.toggle('active-toggle', mode === 'kanban');
}

function bindBasesEvents() {
  byId('basesPreset').addEventListener('change', loadBasesExplorer);
  byId('basesFilterInput').addEventListener('input', renderBasesData);
  byId('basesTierFilter').addEventListener('change', renderBasesData);
  byId('btnBasesViewTable').addEventListener('click', () => setBasesViewMode('table'));
  byId('btnBasesViewKanban').addEventListener('click', () => setBasesViewMode('kanban'));
  byId('btnBasesToggleYaml').addEventListener('click', () => { const w = byId('basesYamlWrap'); w.style.display = w.style.display === 'none' ? 'block' : 'none'; });
  byId('btnBasesCopyYaml').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(basesState.yaml); showToast('Copied .base YAML'); }
    catch { showToast('Clipboard unavailable', true); }
  });
  byId('btnBasesDownload').addEventListener('click', downloadBaseExport);
  document.querySelectorAll('#pane-bases th.sortable').forEach(th => {
    th.addEventListener('click', () => {
      const k = th.getAttribute('data-sort');
      basesState.sortDir = basesState.sortKey === k && basesState.sortDir === 'DESC' ? 'ASC' : 'DESC';
      basesState.sortKey = k;
      renderBasesData();
    });
  });
}
