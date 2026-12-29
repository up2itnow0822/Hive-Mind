const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[c]));

const safeHref = (u) => {
  const s = String(u ?? '').trim();
  return /^https?:\/\//i.test(s) ? s : '';
};

function appendChildren(node, children) {
  for (const ch of children) {
    if (ch === null || ch === undefined || ch === false) continue;
    if (Array.isArray(ch)) appendChildren(node, ch);
    else if (ch instanceof Node) node.appendChild(ch);
    else node.appendChild(document.createTextNode(String(ch)));
  }
}

function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') node.className = String(v);
      else if (k === 'style') node.setAttribute('style', String(v));
      else if (k === 'value') node.value = String(v);
      else if (k === 'selected') node.selected = Boolean(v);
      else if (k === 'disabled') node.disabled = Boolean(v);
      else node.setAttribute(k, v === true ? '' : String(v));
    }
  }
  appendChildren(node, children);
  return node;
}

function svgEl(tag, attrs, ...children) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined) continue;
      node.setAttribute(k, String(v));
    }
  }
  appendChildren(node, children);
  return node;
}

function setDom(target, ...children) {
  if (!target) return;
  target.replaceChildren();
  appendChildren(target, children);
}

function msgSpan(color, text) {
  return h('span', { style: 'color:' + color }, text);
}

function pillEl(cls, text, style) {
  return h('span', { class: cls ? 'pill ' + cls : 'pill', style: style || null }, text);
}

function tierBadgeEl(tier, label) {
  const t = String(tier || 'temp');
  return h('span', { class: 'tier-badge tier-' + t }, label !== undefined ? label : t);
}

function drawerStatEl(label, val, valStyle) {
  return h('div', { class: 'drawer-stat' },
    h('div', { class: 'label' }, label),
    h('div', { class: 'val', style: valStyle || null }, val)
  );
}

function kpiCardEl(label, val, valStyle) {
  return h('div', { class: 'card' },
    h('div', { class: 'stat-label' }, label),
    h('div', { class: 'stat-val', style: valStyle || null }, val)
  );
}

function qbarEl(q, style) {
  const pct = Math.round(Math.max(0, Math.min(1, Number(q || 0))) * 100);
  return h('span', { class: 'qbar', style: style || null },
    h('span', { class: 'qfill', style: 'width:' + pct + '%' })
  );
}

const TIER_COLORS = {
  perm: '#fbbf24',
  long: '#a855f7',
  medium: '#38bdf8',
  short: '#2dd4bf',
  temp: '#94a3b8',
  archived: '#f87171',
  quarantined: '#f87171',
};

const CLUSTER_PALETTE = [
  '#22d3ee', '#f59e0b', '#a855f7', '#38bdf8',
  '#2dd4bf', '#fb7185', '#4ade80', '#fbbf24',
];

const JC_COLOR_MAP = {
  '1': '#ef4444',
  '2': '#f97316',
  '3': '#eab308',
  '4': '#22c55e',
  '5': '#06b6d4',
  '6': '#a855f7',
};

const REDUCED_MOTION = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

const fmtLatency = (ms) => {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return '-';
  if (ms < 1.0) return `${Math.round(ms * 1000)} µs`;
  return `${ms.toFixed(2)} ms`;
};

const fmtAgeDays = (ts) => {
  if (!ts) return '-';
  const sec = typeof ts === 'number' ? ts : Math.floor(Date.parse(ts) / 1000);
  if (!Number.isFinite(sec)) return '-';
  const days = Math.max(0, Math.round((Date.now() / 1000 - sec) / 86400));
  return `${days}d`;
};

const showToast = (msg, isError = false) => {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.style.borderColor = isError ? 'rgba(248,113,113,0.75)' : 'rgba(245,158,11,0.6)';
  el.classList.add('show');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.remove('show'), 3200);
};

// ===== Shared State =====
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

let activeTab = 'cortex';
let lastBloodStatus = null;
let lastSnapshot = null;
let serendipityBridges = [];

// Cortex graph simulation state
const cortex = {
  nodes: [],
  links: [],
  clusters: [],
  nodeById: new Map(),
  bridges: [],
  adj: new Map(),
  alpha: 0,
  alphaTarget: 0,
  alphaMin: 0.001,
  alphaDecay: 0.0228,
  velocityDecay: 0.4,
  theta: 0.9,
  chargeStrength: -48,
  linkDistance: 72,
  cam: { x: 0, y: 0, k: 1 },
  camTween: null,
  posTweens: null,
  hoveredNode: null,
  hoveredEdge: null,
  selectedNode: null,
  focusSet: null,
  dragNode: null,
  dragMoved: false,
  panning: false,
  panStart: null,
  pointerGraph: { x: 0, y: 0 },
  tierFilter: 'all',
  asOfCutoff: null,
  timeRange: { min: 0, max: 0 },
  showHulls: true,
  showPhotons: true,
  showBridges: true,
  showLabels: true,
  activation: {
    active: false,
    hits: [],
    hitIds: new Set(),
    hop1Ids: new Set(),
    hop2Ids: new Set(),
    activeEdgeKeys: new Set(),
    waveStart: 0,
    engine: '',
    latencyMs: 0,
  },
  photons: [],
  needsRedraw: true,
  rafId: null,
  width: 960,
  height: 540,
  dpr: 1,
  quadtree: null,
  lastLayoutEngine: 'rust',
  lastLayoutMs: 0,
  dirtyFrames: 0,
};

// ===== Auth & Fetch Helpers (Bearer header ONLY, zero query-string tokens) =====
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
  }, 300);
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

function downloadBlob(text, filename, mime) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// ===== Tab Navigation =====
function switchTab(tab) {
  activeTab = tab;
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.getAttribute('data-tab') === tab));
  document.querySelectorAll('.tab-pane').forEach(p => p.classList.toggle('active', p.id === 'pane-' + tab));
  if (tab === 'cortex') {
    resizeCortexCanvas();
    cortex.needsRedraw = true;
    ensureCortexLoop();
  }
  if (tab === 'canvas') loadSpatialCanvas();
  if (tab === 'bases') loadBasesExplorer();
  if (tab === 'inbox') loadInboxTab();
  if (tab === 'recall-lab') loadRecallLabTab();
  if (tab === 'contradictions') loadContradictions();
  if (tab === 'provenance') loadProvenanceTab();
  if (tab === 'roi') loadRoiTab();
  if (tab === 'migration') loadMigrationJobs();
  if (tab === 'enterprise') loadEnterpriseTab();
}

document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
});

// ===== Barnes-Hut Quadtree (modeled on d3-force manyBody + spatial hit-test) =====
class QuadNode {
  constructor(x0, y0, x1, y1) {
    this.x0 = x0; this.y0 = y0; this.x1 = x1; this.y1 = y1;
    this.cx = 0; this.cy = 0; this.mass = 0;
    this.body = null;
    this.children = null;
    this.next = null;
  }
}

function buildQuadtree(nodes) {
  if (!nodes.length) return null;
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const n of nodes) {
    if (n.x < minX) minX = n.x;
    if (n.y < minY) minY = n.y;
    if (n.x > maxX) maxX = n.x;
    if (n.y > maxY) maxY = n.y;
  }
  const pad = 16;
  const span = Math.max(maxX - minX, maxY - minY, 10) + pad * 2;
  const root = new QuadNode(minX - pad, minY - pad, minX - pad + span, minY - pad + span);

  for (const n of nodes) {
    if (!Number.isFinite(n.x) || !Number.isFinite(n.y)) continue;
    insertBody(root, n, 0);
  }
  accumulateMass(root);
  return root;
}

function childIndex(q, x, y) {
  const xm = (q.x0 + q.x1) * 0.5;
  const ym = (q.y0 + q.y1) * 0.5;
  return (y >= ym ? 2 : 0) + (x >= xm ? 1 : 0);
}

function subdivide(q) {
  const xm = (q.x0 + q.x1) * 0.5;
  const ym = (q.y0 + q.y1) * 0.5;
  q.children = [
    new QuadNode(q.x0, q.y0, xm, ym),
    new QuadNode(xm, q.y0, q.x1, ym),
    new QuadNode(q.x0, ym, xm, q.y1),
    new QuadNode(xm, ym, q.x1, q.y1),
  ];
}

function insertBody(q, body, depth) {
  if (depth > 22) {
    body._qnext = q.body;
    q.body = body;
    return;
  }
  if (!q.children) {
    if (!q.body) {
      q.body = body;
      body._qnext = null;
      return;
    }
    const existing = q.body;
    if (Math.abs(existing.x - body.x) < 1e-4 && Math.abs(existing.y - body.y) < 1e-4) {
      body._qnext = existing;
      q.body = body;
      return;
    }
    q.body = null;
    subdivide(q);
    let cur = existing;
    while (cur) {
      const nxt = cur._qnext;
      insertBody(q.children[childIndex(q, cur.x, cur.y)], cur, depth + 1);
      cur = nxt;
    }
  }
  insertBody(q.children[childIndex(q, body.x, body.y)], body, depth + 1);
}

function accumulateMass(q) {
  if (!q.children) {
    let m = 0, cx = 0, cy = 0;
    let cur = q.body;
    while (cur) {
      const w = cur.chargeWeight || 1;
      m += w;
      cx += cur.x * w;
      cy += cur.y * w;
      cur = cur._qnext;
    }
    q.mass = m;
    q.cx = m ? cx / m : 0;
    q.cy = m ? cy / m : 0;
    return;
  }
  let m = 0, cx = 0, cy = 0;
  for (const ch of q.children) {
    accumulateMass(ch);
    m += ch.mass;
    cx += ch.cx * ch.mass;
    cy += ch.cy * ch.mass;
  }
  q.mass = m;
  q.cx = m ? cx / m : 0;
  q.cy = m ? cy / m : 0;
}

function applyBarnesHut(q, node, alpha, strength, theta2) {
  if (!q || q.mass === 0) return;
  if (!q.children && q.body === node && !node._qnext) return;

  const dx = q.cx - node.x;
  const dy = q.cy - node.y;
  let dist2 = dx * dx + dy * dy;
  const w = q.x1 - q.x0;

  if (!q.children || (w * w / theta2 < dist2)) {
    if (dist2 < 1) dist2 = 1;
    const f = (strength * q.mass * alpha) / dist2;
    node.vx += dx * f;
    node.vy += dy * f;
    return;
  }
  for (const ch of q.children) {
    if (ch.mass > 0) applyBarnesHut(ch, node, alpha, strength, theta2);
  }
}

function quadtreeFindNearest(nodes, gx, gy, maxDist) {
  let best = null;
  let bestD2 = maxDist * maxDist;
  for (let i = nodes.length - 1; i >= 0; i--) {
    const n = nodes[i];
    if (!isNodeVisible(n)) continue;
    const r = (n.radius || 8) + maxDist * 0.35;
    const dx = n.x - gx;
    const dy = n.y - gy;
    const d2 = dx * dx + dy * dy;
    if (d2 <= r * r && d2 < bestD2 + r * r * 0.25) {
      if (!best || d2 < bestD2) {
        best = n;
        bestD2 = d2;
      }
    }
  }
  return best;
}

// ===== Monotone Chain Convex Hull for Cluster Hulls =====
function convexHull(pts) {
  if (pts.length < 3) return pts;
  const s = pts.slice().sort((a, b) => a.x === b.x ? a.y - b.y : a.x - b.x);
  const cross = (o, a, b) => (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x);
  const lower = [];
  for (const p of s) {
    while (lower.length >= 2 && cross(lower[lower.length - 2], lower[lower.length - 1], p) <= 0) lower.pop();
    lower.push(p);
  }
  const upper = [];
  for (let i = s.length - 1; i >= 0; i--) {
    const p = s[i];
    while (upper.length >= 2 && cross(upper[upper.length - 2], upper[upper.length - 1], p) <= 0) upper.pop();
    upper.push(p);
  }
  lower.pop();
  upper.pop();
  return lower.concat(upper);
}

// ===== Cortex Graph Data Loading & Physics =====
function isNodeVisible(n) {
  if (cortex.tierFilter !== 'all') {
    if (cortex.tierFilter === 'quarantined') {
      if (!n.quarantined) return false;
    } else if (n.tier !== cortex.tierFilter) {
      return false;
    }
  }
  if (cortex.asOfCutoff !== null && n.created_at && n.created_at > cortex.asOfCutoff) {
    return false;
  }
  return true;
}

function buildGraphAdjacency() {
  const adj = new Map();
  const deg = new Map();
  for (const n of cortex.nodes) {
    adj.set(n.id, []);
    deg.set(n.id, 0);
  }
  for (const l of cortex.links) {
    const sid = l.sourceNode?.id || l.source;
    const tid = l.targetNode?.id || l.target;
    if (adj.has(sid) && adj.has(tid)) {
      adj.get(sid).push({ to: tid, edge: l });
      adj.get(tid).push({ to: sid, edge: l });
      deg.set(sid, (deg.get(sid) || 0) + 1);
      deg.set(tid, (deg.get(tid) || 0) + 1);
    }
  }
  cortex.adj = adj;
  for (const n of cortex.nodes) {
    n.degree = deg.get(n.id) || 0;
    const baseR = typeof n.radius === 'number' && Number.isFinite(n.radius)
      ? n.radius
      : 6 + Math.sqrt(n.access_count || 0) * 2;
    n.radius = Math.max(6, Math.min(24, baseR * 0.72 + Math.min(4, n.degree * 0.45)));
    n.chargeWeight = 1 + Math.min(2, n.degree * 0.08);
  }
}

function seedPhotons() {
  cortex.photons = [];
  if (REDUCED_MOTION) return;
  const maxPhotons = Math.min(90, cortex.links.length);
  for (let i = 0; i < maxPhotons; i++) {
    const l = cortex.links[i];
    if (!l || l.edge_type === 'contradicts') continue;
    const ph = l.pheromone || 0;
    if (ph > 0.08 || i % 3 === 0) {
      cortex.photons.push({
        link: l,
        t: Math.random(),
        speed: 0.0028 + Math.min(0.008, ph * 0.006),
        isWave: false,
        color: ph > 0.25 ? '#fbbf24' : '#22d3ee',
      });
    }
  }
}

async function loadCortexSnapshot(autoFit = false) {
  let snap = null;
  const resp = await apiFetch('/v1/graph/snapshot?limit=2000&include_quarantined=true&include_layout=true').catch(() => null);
  if (resp && resp.ok) {
    snap = await resp.json();
  } else {
    const legacy = await apiFetch('/v1/graph').catch(() => null);
    if (legacy && legacy.ok) {
      const g = await legacy.json();
      snap = {
        engine: 'rust',
        total_nodes: (g.nodes || []).length,
        total_edges: (g.edges || []).length,
        nodes: (g.nodes || []).map((n, i) => ({
          id: n.id,
          title: n.label || n.id,
          content_preview: n.label || '',
          tier: n.tier || 'short',
          status: n.quarantined ? 'quarantined' : (['perm', 'long'].includes(n.tier) ? 'trusted' : 'provisional'),
          q_value: n.q_value ?? 0.5,
          access_count: n.access_count || 0,
          cluster_id: i % 4,
          tags: [],
          pinned: false,
          quarantined: Boolean(n.quarantined),
          privacy_tier: n.privacy_tier || 'local_only',
          created_at: null,
        })),
        edges: (g.edges || []).map((e, idx) => ({
          id: e.id || `edge_${idx}`,
          source: e.source,
          target: e.target,
          edge_type: e.edge_type || 'associates',
          weight: e.weight ?? 0.5,
          pheromone: e.pheromone ?? 0,
          confirmed: true,
        })),
        clusters: [],
      };
    }
  }
  if (!snap) return;

  lastSnapshot = snap;
  const prevById = cortex.nodeById;
  const rawNodes = snap.nodes || [];
  let minTs = Infinity, maxTs = -Infinity;

  cortex.nodes = rawNodes.map((n, i) => {
    const old = prevById.get(n.id);
    if (typeof n.created_at === 'number' && Number.isFinite(n.created_at)) {
      if (n.created_at < minTs) minTs = n.created_at;
      if (n.created_at > maxTs) maxTs = n.created_at;
    }
    const angle = (i / Math.max(1, rawNodes.length)) * Math.PI * 2;
    const ring = 90 + (i % 6) * 44;
    const hasCoords = typeof n.x === 'number' && Number.isFinite(n.x) && typeof n.y === 'number' && Number.isFinite(n.y);
    const x = old ? old.x : (hasCoords ? n.x : Math.cos(angle) * ring);
    const y = old ? old.y : (hasCoords ? n.y : Math.sin(angle) * ring);
    return {
      ...n,
      x, y,
      vx: old ? old.vx : 0,
      vy: old ? old.vy : 0,
      fx: old && old.fx !== undefined ? old.fx : (n.pinned ? x : undefined),
      fy: old && old.fy !== undefined ? old.fy : (n.pinned ? y : undefined),
      radius: n.radius || 8,
    };
  });

  cortex.nodeById = new Map(cortex.nodes.map(n => [n.id, n]));
  cortex.links = (snap.edges || [])
    .map(e => ({
      ...e,
      sourceNode: cortex.nodeById.get(e.source),
      targetNode: cortex.nodeById.get(e.target),
    }))
    .filter(e => e.sourceNode && e.targetNode);
  cortex.clusters = snap.clusters || [];
  buildGraphAdjacency();
  seedPhotons();

  if (Number.isFinite(minTs) && Number.isFinite(maxTs) && maxTs > minTs) {
    cortex.timeRange = { min: minTs, max: maxTs };
  }

  const engine = snap.engine || 'rust';
  cortex.lastLayoutEngine = engine;
  const engPill = document.getElementById('cortexEnginePill');
  engPill.textContent = `engine: ${engine.toUpperCase()}`;
  engPill.className = engine.includes('blood') ? 'pill blood' : 'pill cyan';

  document.getElementById('tabGraphBadge').textContent = String(cortex.nodes.length);
  document.getElementById('cortexCountsPill').textContent =
    `${cortex.nodes.length} nodes · ${cortex.links.length} edges · ${cortex.clusters.length || countUniqueClusters()} clusters`;

  const needWarmup = cortex.nodes.some(n => !prevById.has(n.id)) && !rawNodes.some(n => typeof n.x === 'number' && n.x !== 0);
  if (needWarmup || cortex.alpha < 0.05) {
    cortex.alpha = REDUCED_MOTION ? 0.5 : 0.75;
    if (REDUCED_MOTION) {
      for (let t = 0; t < 40; t++) stepCortexPhysics();
      cortex.alpha = 0;
    }
  }
  cortex.needsRedraw = true;
  if (autoFit && cortex.nodes.length) {
    fitCortexView(REDUCED_MOTION ? 0 : 420);
  }
  ensureCortexLoop();
  refreshQuarantinePanel();
}

function countUniqueClusters() {
  return new Set(cortex.nodes.map(n => n.cluster_id ?? 0)).size;
}

function stepCortexPhysics() {
  const nodes = cortex.nodes;
  const links = cortex.links;
  if (!nodes.length) return;

  cortex.alpha += (cortex.alphaTarget - cortex.alpha) * cortex.alphaDecay;
  const alpha = cortex.alpha;
  const tree = buildQuadtree(nodes);
  cortex.quadtree = tree;
  const theta2 = cortex.theta * cortex.theta;

  for (const n of nodes) {
    if (n.fx !== undefined && n.fy !== undefined) continue;
    applyBarnesHut(tree, n, alpha, cortex.chargeStrength, theta2);
  }

  for (const l of links) {
    const s = l.sourceNode, t = l.targetNode;
    if (!s || !t || s === t) continue;
    let dx = t.x + t.vx - s.x - s.vx;
    let dy = t.y + t.vy - s.y - s.vy;
    let dist = Math.hypot(dx, dy) || 0.001;
    const minDeg = Math.max(1, Math.min(s.degree || 1, t.degree || 1));
    const strength = 1 / minDeg;
    const bias = (s.degree || 1) / Math.max(1, (s.degree || 1) + (t.degree || 1));
    const targetDist = cortex.linkDistance + (s.radius + t.radius) * 0.8;
    const k = ((dist - targetDist) / dist) * alpha * strength * 0.55;
    dx *= k;
    dy *= k;
    if (t.fx === undefined) { t.vx -= dx * bias; t.vy -= dy * bias; }
    if (s.fx === undefined) { s.vx += dx * (1 - bias); s.vy += dy * (1 - bias); }
  }

  let sx = 0, sy = 0;
  for (const n of nodes) { sx += n.x; sy += n.y; }
  const cx = sx / nodes.length;
  const cy = sy / nodes.length;
  for (const n of nodes) {
    if (n.fx === undefined) n.x -= cx * 0.05;
    if (n.fy === undefined) n.y -= cy * 0.05;
  }

  const friction = 1 - cortex.velocityDecay;
  for (const n of nodes) {
    if (n.fx !== undefined && n.fy !== undefined) {
      n.x = n.fx; n.y = n.fy; n.vx = 0; n.vy = 0;
    } else {
      n.vx *= friction;
      n.vy *= friction;
      n.x += n.vx;
      n.y += n.vy;
    }
  }

  // Light collision resolution for clean spacing
  if (nodes.length <= 600) {
    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j];
        const dx = b.x - a.x, dy = b.y - a.y;
        const minD = (a.radius || 8) + (b.radius || 8) + 6;
        const d2 = dx * dx + dy * dy;
        if (d2 < minD * minD && d2 > 0.0001) {
          const d = Math.sqrt(d2);
          const push = (minD - d) * 0.35 / d;
          if (a.fx === undefined) { a.x -= dx * push; a.y -= dy * push; }
          if (b.fx === undefined) { b.x += dx * push; b.y += dy * push; }
        }
      }
    }
  }
}

async function syncBloodLayout() {
  const btn = document.getElementById('btnSyncBloodLayout');
  const msg = document.getElementById('cortexLayoutMsg');
  btn.disabled = true;
  msg.textContent = 'Running Barnes-Hut layout via /v1/graph/layout...';
  const pinned = {};
  for (const n of cortex.nodes) {
    if (n.fx !== undefined && n.fy !== undefined) {
      pinned[n.id] = { x: n.fx, y: n.fy };
    }
  }
  try {
    const resp = await apiFetch('/v1/graph/layout', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        node_ids: cortex.nodes.map(n => n.id),
        iterations: 120,
        theta: 0.9,
        charge_strength: -45.0,
        link_distance: 68.0,
        link_strength: 0.4,
        velocity_decay: 0.4,
        alpha_decay: 0.0228,
        alpha_min: 0.001,
        center_strength: 0.1,
        collide_radius_padding: 5.0,
        seed: 1337,
        pinned,
        prefer_blood: true,
      }),
    });
    if (!resp.ok) {
      msg.textContent = `Layout HTTP ${resp.status} — using client Barnes-Hut fallback.`;
      cortex.alpha = 0.85;
      ensureCortexLoop();
      return;
    }
    const data = await resp.json();
    const positions = data.positions || {};
    const startMap = new Map();
    const targetMap = new Map();
    for (const n of cortex.nodes) {
      const p = positions[n.id];
      if (!p) continue;
      if (!Number.isFinite(p.x) || !Number.isFinite(p.y)) continue;
      startMap.set(n.id, { x: n.x, y: n.y });
      targetMap.set(n.id, { x: p.x, y: p.y, pinned: Boolean(p.pinned) });
    }
    cortex.posTweens = {
      start: performance.now(),
      duration: REDUCED_MOTION ? 0 : 620,
      from: startMap,
      to: targetMap,
    };
    cortex.alpha = 0;
    const eng = data.engine || 'rust';
    cortex.lastLayoutEngine = eng;
    cortex.lastLayoutMs = data.elapsed_ms || 0;
    const pill = document.getElementById('cortexEnginePill');
    pill.textContent = `engine: ${eng.toUpperCase()} · ${fmtLatency(data.elapsed_ms)}`;
    pill.className = eng.includes('blood') ? 'pill blood' : 'pill cyan';
    msg.textContent = `Synced ${data.node_count} nodes · ${data.iterations_run} iters · α=${Number(data.final_alpha || 0).toFixed(4)} (${fmtLatency(data.elapsed_ms)})`;
    showToast(`Layout synced via ${eng.toUpperCase()} (${fmtLatency(data.elapsed_ms)})`);
    setTimeout(() => fitCortexView(380), 650);
    cortex.needsRedraw = true;
    ensureCortexLoop();
  } finally {
    btn.disabled = false;
  }
}

// ===== Cortex Coordinate Transforms =====
function screen2Graph(sx, sy) {
  return {
    x: (sx - cortex.width * 0.5 - cortex.cam.x) / cortex.cam.k,
    y: (sy - cortex.height * 0.5 - cortex.cam.y) / cortex.cam.k,
  };
}

function graph2Screen(gx, gy) {
  return {
    x: gx * cortex.cam.k + cortex.width * 0.5 + cortex.cam.x,
    y: gy * cortex.cam.k + cortex.height * 0.5 + cortex.cam.y,
  };
}

function fitCortexView(duration = 400) {
  const vis = cortex.nodes.filter(isNodeVisible);
  if (!vis.length) return;
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const n of vis) {
    const r = (n.radius || 8) + 22;
    if (n.x - r < minX) minX = n.x - r;
    if (n.x + r > maxX) maxX = n.x + r;
    if (n.y - r < minY) minY = n.y - r;
    if (n.y + r > maxY) maxY = n.y + r;
  }
  const dx = Math.max(80, maxX - minX);
  const dy = Math.max(80, maxY - minY);
  const pad = 78;
  const k = Math.max(0.18, Math.min(1.42, Math.min((cortex.width - pad * 2) / dx, (cortex.height - pad * 2) / dy)));
  const cx = (minX + maxX) * 0.5;
  const cy = (minY + maxY) * 0.5;
  tweenCamera(-cx * k, -cy * k, k, duration);
}

function focusCortexNode(node, zoomK = 1.65, duration = 450) {
  if (!node) return;
  const k = Math.max(cortex.cam.k, zoomK);
  tweenCamera(-node.x * k, -node.y * k, Math.min(4.0, k), duration);
}

function tweenCamera(tx, ty, tk, duration) {
  if (duration <= 0) {
    cortex.cam = { x: tx, y: ty, k: tk };
    cortex.camTween = null;
    updateZoomLabel();
    cortex.needsRedraw = true;
    return;
  }
  cortex.camTween = {
    start: performance.now(),
    duration,
    from: { ...cortex.cam },
    to: { x: tx, y: ty, k: tk },
  };
  ensureCortexLoop();
}

function updateZoomLabel() {
  const el = document.getElementById('cortexZoomLabel');
  if (el) el.textContent = `zoom: ${cortex.cam.k.toFixed(2)}x`;
}

// ===== Cortex Canvas Drawing Primitives =====
function drawHexagon(ctx, x, y, r) {
  ctx.beginPath();
  for (let i = 0; i < 6; i++) {
    const a = (Math.PI / 3) * i - Math.PI / 6;
    const px = x + Math.cos(a) * r;
    const py = y + Math.sin(a) * r;
    if (i === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  }
  ctx.closePath();
}

function bezierControlPoint(s, t, curvature = 0.16) {
  const mx = (s.x + t.x) * 0.5;
  const my = (s.y + t.y) * 0.5;
  const dx = t.x - s.x;
  const dy = t.y - s.y;
  const len = Math.hypot(dx, dy) || 1;
  return {
    x: mx + (-dy / len) * len * curvature,
    y: my + (dx / len) * len * curvature,
  };
}

function quadPoint(s, c, t, u) {
  const inv = 1 - u;
  return {
    x: inv * inv * s.x + 2 * inv * u * c.x + u * u * t.x,
    y: inv * inv * s.y + 2 * inv * u * c.y + u * u * t.y,
  };
}

function drawClusterHulls(ctx, k) {
  const groups = new Map();
  for (const n of cortex.nodes) {
    if (!isNodeVisible(n)) continue;
    const cid = n.cluster_id ?? 0;
    if (!groups.has(cid)) groups.set(cid, []);
    groups.get(cid).push(n);
  }
  const labelMap = new Map((cortex.clusters || []).map(c => [c.cluster_id, c.label]));

  for (const [cid, list] of groups) {
    if (list.length < 2) continue;
    const color = CLUSTER_PALETTE[Math.abs(cid) % CLUSTER_PALETTE.length];
    let cx = 0, cy = 0;
    for (const n of list) { cx += n.x; cy += n.y; }
    cx /= list.length; cy /= list.length;

    const paddedPts = [];
    for (const n of list) {
      const dx = n.x - cx, dy = n.y - cy;
      const len = Math.hypot(dx, dy) || 1;
      const p = (n.radius || 8) + 28;
      paddedPts.push({ x: n.x + (dx / len) * p, y: n.y + (dy / len) * p });
      if (list.length === 2) {
        paddedPts.push({ x: n.x + (-dy / len) * p, y: n.y + (dx / len) * p });
        paddedPts.push({ x: n.x - (-dy / len) * p, y: n.y - (dx / len) * p });
      }
    }
    const hull = convexHull(paddedPts);
    if (hull.length < 3) continue;

    ctx.save();
    ctx.beginPath();
    for (let i = 0; i < hull.length; i++) {
      const p0 = hull[i];
      const p1 = hull[(i + 1) % hull.length];
      const mx = (p0.x + p1.x) * 0.5;
      const my = (p0.y + p1.y) * 0.5;
      if (i === 0) {
        const last = hull[hull.length - 1];
        ctx.moveTo((last.x + p0.x) * 0.5, (last.y + p0.y) * 0.5);
      }
      ctx.quadraticCurveTo(p0.x, p0.y, mx, my);
    }
    ctx.closePath();
    ctx.fillStyle = color + '10';
    ctx.strokeStyle = color + '36';
    ctx.lineWidth = Math.max(0.8, 1.2 / k);
    ctx.fill();
    ctx.stroke();

    let topPt = hull[0];
    for (const p of hull) if (p.y < topPt.y) topPt = p;
    const rawLabel = labelMap.get(cid) || `cluster ${cid}`;
    const fs = Math.max(8, Math.min(13, 11 / Math.max(0.55, k)));
    ctx.font = `700 ${fs}px ui-monospace, monospace`;
    ctx.fillStyle = color + 'aa';
    ctx.textAlign = 'center';
    ctx.fillText(rawLabel.toUpperCase(), cx, topPt.y - 6 / k);
    ctx.restore();
  }
}

function drawCortexFrame(now) {
  const canvas = document.getElementById('cortexCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const w = cortex.width, h = cortex.height, dpr = cortex.dpr;
  const k = cortex.cam.k;

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  // Subtle ambient hex vignette in screen space
  const vg = ctx.createRadialGradient(w * 0.5, h * 0.45, 20, w * 0.5, h * 0.45, Math.max(w, h) * 0.65);
  vg.addColorStop(0, 'rgba(20, 40, 74, 0.25)');
  vg.addColorStop(1, 'rgba(2, 5, 11, 0)');
  ctx.fillStyle = vg;
  ctx.fillRect(0, 0, w, h);

  if (!cortex.nodes.length) {
    ctx.save();
    drawHexagon(ctx, w * 0.5, h * 0.46, 38);
    ctx.strokeStyle = 'rgba(245, 158, 11, 0.32)';
    ctx.lineWidth = 1.6;
    ctx.stroke();
    drawHexagon(ctx, w * 0.5, h * 0.46, 22);
    ctx.strokeStyle = 'rgba(34, 211, 238, 0.28)';
    ctx.lineWidth = 1.1;
    ctx.stroke();
    ctx.fillStyle = 'rgba(142, 160, 188, 0.85)';
    ctx.font = '600 13px ui-sans-serif, system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('No engrams loaded yet — ingest memories or sync a vault to illuminate the Hive Cortex.', w * 0.5, h * 0.46 + 62);
    ctx.restore();
    return;
  }

  ctx.translate(w * 0.5 + cortex.cam.x, h * 0.5 + cortex.cam.y);
  ctx.scale(k, k);

  if (cortex.showHulls && cortex.nodes.length > 0) {
    drawClusterHulls(ctx, k);
  }

  const wave = cortex.activation;
  const hasFocus = Boolean(cortex.focusSet);
  const pulsePhase = (now * 0.003) % (Math.PI * 2);

  // Batched stroke rendering grouped by style class
  const batches = {
    normal: [],
    pheromone: [],
    contradict: [],
    activeWave: [],
  };

  for (const l of cortex.links) {
    if (!isNodeVisible(l.sourceNode) || !isNodeVisible(l.targetNode)) continue;
    const edgeKey = `${l.source}|${l.target}`;
    const revKey = `${l.target}|${l.source}`;
    if (wave.active && (wave.activeEdgeKeys.has(edgeKey) || wave.activeEdgeKeys.has(revKey))) {
      batches.activeWave.push(l);
    } else if (l.edge_type === 'contradicts') {
      batches.contradict.push(l);
    } else if ((l.pheromone || 0) >= 0.18) {
      batches.pheromone.push(l);
    } else {
      batches.normal.push(l);
    }
  }

  const strokeBatch = (list, color, width, dash, drawArrows) => {
    if (!list.length) return;
    ctx.save();
    ctx.beginPath();
    ctx.strokeStyle = color;
    ctx.lineWidth = width / Math.max(0.5, k);
    if (dash) ctx.setLineDash(dash.map(v => v / Math.max(0.5, k)));
    for (const l of list) {
      const s = l.sourceNode, t = l.targetNode;
      if (s === t) {
        const d = 26;
        ctx.moveTo(s.x, s.y);
        ctx.bezierCurveTo(s.x - d, s.y - d, s.x + d, s.y - d, s.x, s.y);
      } else {
        const c = bezierControlPoint(s, t, 0.14);
        ctx.moveTo(s.x, s.y);
        ctx.quadraticCurveTo(c.x, c.y, t.x, t.y);
      }
    }
    ctx.stroke();

    if (drawArrows && k >= 0.65) {
      ctx.setLineDash([]);
      ctx.fillStyle = color;
      const aLen = 6 / Math.max(0.6, k);
      for (const l of list) {
        const s = l.sourceNode, t = l.targetNode;
        if (s === t) continue;
        const c = bezierControlPoint(s, t, 0.14);
        const p = quadPoint(s, c, t, 0.56);
        const pPrev = quadPoint(s, c, t, 0.50);
        const ang = Math.atan2(p.y - pPrev.y, p.x - pPrev.x);
        ctx.beginPath();
        ctx.moveTo(p.x, p.y);
        ctx.lineTo(p.x - Math.cos(ang - 0.42) * aLen, p.y - Math.sin(ang - 0.42) * aLen);
        ctx.lineTo(p.x - Math.cos(ang + 0.42) * aLen, p.y - Math.sin(ang + 0.42) * aLen);
        ctx.closePath();
        ctx.fill();
      }
    }
    ctx.restore();
  };

  const dimNorm = wave.active || hasFocus ? 'rgba(100, 126, 165, 0.12)' : 'rgba(100, 140, 190, 0.28)';
  strokeBatch(batches.normal, dimNorm, 1.0, null, false);
  strokeBatch(batches.pheromone, wave.active ? 'rgba(245,158,11,0.22)' : 'rgba(245,158,11,0.62)', 1.6, null, true);
  strokeBatch(batches.contradict, 'rgba(248,113,113,0.68)', 1.5, [5, 4], true);
  strokeBatch(batches.activeWave, 'rgba(34,211,238,0.92)', 2.4, null, true);

  // Serendipity cross-cluster bridge arcs
  if (cortex.showBridges && cortex.bridges.length) {
    ctx.save();
    for (const br of cortex.bridges) {
      const ev = br.evidence || [];
      if (ev.length < 2) continue;
      const a = cortex.nodeById.get(ev[0].engram_id);
      const b = cortex.nodeById.get(ev[1].engram_id);
      if (!a || !b || !isNodeVisible(a) || !isNodeVisible(b)) continue;
      const c = bezierControlPoint(a, b, 0.34);
      const grad = ctx.createLinearGradient(a.x, a.y, b.x, b.y);
      grad.addColorStop(0, '#f59e0b');
      grad.addColorStop(0.5, '#c084fc');
      grad.addColorStop(1, '#22d3ee');
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.quadraticCurveTo(c.x, c.y, b.x, b.y);
      ctx.strokeStyle = grad;
      ctx.lineWidth = 2.1 / Math.max(0.5, k);
      ctx.setLineDash([7 / k, 5 / k]);
      ctx.stroke();

      if (!REDUCED_MOTION) {
        const u = ((now * 0.00045) + (br.score || 0)) % 1;
        const pt = quadPoint(a, c, b, u);
        ctx.setLineDash([]);
        ctx.fillStyle = '#fde68a';
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 3.2 / Math.max(0.6, k), 0, Math.PI * 2);
        ctx.fill();
      }
    }
    ctx.restore();
  }

  // Animated directional pheromone & activation wave photons
  if (cortex.showPhotons && !REDUCED_MOTION) {
    ctx.save();
    for (const ph of cortex.photons) {
      const l = ph.link;
      if (!l || !isNodeVisible(l.sourceNode) || !isNodeVisible(l.targetNode)) continue;
      if (l.sourceNode === l.targetNode) continue;
      const c = bezierControlPoint(l.sourceNode, l.targetNode, 0.14);
      const pt = quadPoint(l.sourceNode, c, l.targetNode, ph.t);
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, (ph.isWave ? 3.5 : 2.1) / Math.max(0.6, k), 0, Math.PI * 2);
      ctx.fillStyle = ph.color;
      ctx.shadowColor = ph.color;
      ctx.shadowBlur = ph.isWave ? 10 : 5;
      ctx.fill();
    }
    ctx.restore();
  }

  // Nodes
  for (const n of cortex.nodes) {
    if (!isNodeVisible(n)) continue;
    const isHit = wave.active && wave.hitIds.has(n.id);
    const isHop1 = wave.active && wave.hop1Ids.has(n.id);
    const isHop2 = wave.active && wave.hop2Ids.has(n.id);
    const isSelected = cortex.selectedNode && cortex.selectedNode.id === n.id;
    const isHovered = cortex.hoveredNode && cortex.hoveredNode.id === n.id;
    const inFocus = !hasFocus || cortex.focusSet.has(n.id);
    const baseColor = n.quarantined ? '#f87171' : (TIER_COLORS[n.tier] || '#94a3b8');
    const r = n.radius || 8;

    let alphaMul = 1.0;
    if (wave.active && !isHit && !isHop1 && !isHop2) alphaMul = 0.22;
    else if (hasFocus && !inFocus) alphaMul = 0.2;

    ctx.save();
    ctx.globalAlpha = alphaMul;

    // Pheromone / activation halo
    const glowStrength = isHit ? 1.0 : isHop1 ? 0.65 : isSelected ? 0.9 : (n.q_value || 0.5) * 0.45;
    if (glowStrength > 0.2) {
      const hr = r * (isHit ? 2.8 : 2.1);
      const hg = ctx.createRadialGradient(n.x, n.y, r * 0.3, n.x, n.y, hr);
      const hc = isHit ? '#22d3ee' : (isHop1 ? '#fbbf24' : baseColor);
      hg.addColorStop(0, hc + '55');
      hg.addColorStop(1, hc + '00');
      ctx.fillStyle = hg;
      ctx.beginPath();
      ctx.arc(n.x, n.y, hr, 0, Math.PI * 2);
      ctx.fill();
    }

    // Sonar ring on active recall wave hit
    if (isHit && !REDUCED_MOTION) {
      const elapsed = ((now - wave.waveStart) * 0.0011) % 1.4;
      const sr = r + elapsed * 30;
      const sa = Math.max(0, 1 - elapsed / 1.4);
      ctx.beginPath();
      ctx.arc(n.x, n.y, sr, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(34, 211, 238, ${sa * 0.85})`;
      ctx.lineWidth = 1.8 / Math.max(0.6, k);
      ctx.stroke();
    }

    // Guard-Bee pulsing caution ring on quarantined nodes
    if (n.quarantined && !REDUCED_MOTION) {
      const qr = r + 4 + Math.sin(pulsePhase * 1.4) * 2.5;
      ctx.beginPath();
      ctx.arc(n.x, n.y, qr, 0, Math.PI * 2);
      ctx.strokeStyle = 'rgba(248,113,113,0.65)';
      ctx.lineWidth = 1.2 / Math.max(0.6, k);
      ctx.stroke();
    }

    const useHex = n.tier === 'perm' || n.tier === 'long' || n.quarantined;
    if (useHex) {
      drawHexagon(ctx, n.x, n.y, r + 1.2);
    } else {
      ctx.beginPath();
      ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
    }
    ctx.fillStyle = baseColor;
    ctx.fill();
    ctx.strokeStyle = isSelected || isHit ? '#ffffff' : isHovered ? '#fde68a' : '#060a14';
    ctx.lineWidth = (isSelected || isHit ? 2.4 : 1.4) / Math.max(0.6, k);
    ctx.stroke();

    // Inner specular core for crisp Hive gem aesthetic
    ctx.beginPath();
    ctx.arc(n.x - r * 0.2, n.y - r * 0.2, r * 0.34, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(255,255,255,0.42)';
    ctx.fill();

    // Pinned diamond badge
    if (n.fx !== undefined && n.fy !== undefined) {
      const px = n.x + r * 0.78;
      const py = n.y - r * 0.78;
      const d = 3.2 / Math.max(0.6, k);
      ctx.beginPath();
      ctx.moveTo(px, py - d);
      ctx.lineTo(px + d, py);
      ctx.lineTo(px, py + d);
      ctx.lineTo(px - d, py);
      ctx.closePath();
      ctx.fillStyle = '#fde68a';
      ctx.fill();
    }

    ctx.restore();
  }

  // LOD labels with priority-ordered bounding-box collision culling
  if (cortex.showLabels) {
    const labelFontSize = Math.max(8, Math.min(13, 11.5 / Math.max(0.65, Math.sqrt(k))));
    ctx.font = `600 ${labelFontSize}px ui-sans-serif, system-ui, sans-serif`;
    ctx.textBaseline = 'middle';
    ctx.textAlign = 'left';
    const drawnBoxes = [];
    const padX = 5 / Math.max(0.6, k);
    const padY = 3 / Math.max(0.6, k);
    const pillH = labelFontSize + padY * 2;

    const candidates = [];
    for (const n of cortex.nodes) {
      if (!isNodeVisible(n)) continue;
      const isHit = wave.active && wave.hitIds.has(n.id);
      const isSelected = cortex.selectedNode && cortex.selectedNode.id === n.id;
      const isHovered = cortex.hoveredNode && cortex.hoveredNode.id === n.id;
      const isHub = (n.degree || 0) >= 4 || n.tier === 'perm';
      const show = isHit || isSelected || isHovered || (k >= 1.05) || (k >= 0.58 && isHub);
      if (!show) continue;
      const prio = isSelected ? 4 : isHovered ? 3 : isHit ? 2 : isHub ? 1 : 0;
      candidates.push({ n, isHit, isSelected, isHovered, prio });
    }
    candidates.sort((a, b) => b.prio - a.prio || (b.n.q_value || 0) - (a.n.q_value || 0));

    for (const item of candidates) {
      const { n, isHit, isSelected, isHovered, prio } = item;
      const raw = (n.title || n.id).slice(0, isHovered || isSelected ? 36 : 22);
      const textW = ctx.measureText(raw).width;
      const lx = n.x + (n.radius || 8) + 6 / Math.max(0.6, k);
      const ly = n.y;
      const rx = lx - padX;
      const ry = ly - pillH * 0.5;
      const rw = textW + padX * 2;
      const margin = 3 / Math.max(0.6, k);
      const collides = prio < 3 && drawnBoxes.some(b =>
        rx < b.x + b.w + margin && rx + rw + margin > b.x &&
        ry < b.y + b.h + margin && ry + pillH + margin > b.y
      );
      if (collides) continue;
      drawnBoxes.push({ x: rx, y: ry, w: rw, h: pillH });

      ctx.save();
      ctx.fillStyle = isHit || isSelected ? 'rgba(6, 15, 28, 0.94)' : 'rgba(6, 10, 19, 0.82)';
      ctx.strokeStyle = isHit ? 'rgba(34,211,238,0.85)' : isSelected ? 'rgba(245,158,11,0.85)' : 'rgba(148,163,184,0.28)';
      ctx.lineWidth = 1 / Math.max(0.6, k);
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(rx, ry, rw, pillH, 4 / Math.max(0.6, k));
      else ctx.rect(rx, ry, rw, pillH);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = isHit ? '#a5f3fc' : '#e6edf7';
      ctx.fillText(raw, lx, ly);
      ctx.restore();
    }
  }
}

function cortexTick(now) {
  cortex.rafId = null;
  if (activeTab !== 'cortex') return;

  let active = false;

  if (cortex.camTween) {
    const t = Math.min(1, (now - cortex.camTween.start) / Math.max(1, cortex.camTween.duration));
    const ease = 1 - (1 - t) * (1 - t);
    cortex.cam.x = cortex.camTween.from.x + (cortex.camTween.to.x - cortex.camTween.from.x) * ease;
    cortex.cam.y = cortex.camTween.from.y + (cortex.camTween.to.y - cortex.camTween.from.y) * ease;
    cortex.cam.k = cortex.camTween.from.k + (cortex.camTween.to.k - cortex.camTween.from.k) * ease;
    updateZoomLabel();
    if (t >= 1) cortex.camTween = null;
    active = true;
  }

  if (cortex.posTweens) {
    const t = cortex.posTweens.duration <= 0 ? 1 : Math.min(1, (now - cortex.posTweens.start) / cortex.posTweens.duration);
    const ease = 1 - Math.pow(1 - t, 3);
    for (const n of cortex.nodes) {
      const f = cortex.posTweens.from.get(n.id);
      const to = cortex.posTweens.to.get(n.id);
      if (f && to) {
        n.x = f.x + (to.x - f.x) * ease;
        n.y = f.y + (to.y - f.y) * ease;
        if (to.pinned) { n.fx = to.x; n.fy = to.y; }
      }
    }
    if (t >= 1) cortex.posTweens = null;
    active = true;
  }

  if (cortex.alpha > cortex.alphaMin || cortex.alphaTarget > 0) {
    stepCortexPhysics();
    active = true;
  }

  if (cortex.showPhotons && !REDUCED_MOTION && cortex.photons.length > 0) {
    for (const ph of cortex.photons) {
      ph.t = (ph.t + ph.speed) % 1;
    }
    active = true;
  }

  if (cortex.activation.active && !REDUCED_MOTION) active = true;
  if (cortex.bridges.length && cortex.showBridges && !REDUCED_MOTION) active = true;
  if (cortex.nodes.some(n => n.quarantined) && !REDUCED_MOTION) active = true;

  if (active || cortex.needsRedraw) {
    drawCortexFrame(now);
    cortex.needsRedraw = false;
  }

  if (active) {
    cortex.rafId = requestAnimationFrame(cortexTick);
  }
}

function ensureCortexLoop() {
  if (!cortex.rafId && activeTab === 'cortex') {
    cortex.rafId = requestAnimationFrame(cortexTick);
  }
}

function resizeCortexCanvas() {
  const wrap = document.getElementById('cortexStageWrap');
  const canvas = document.getElementById('cortexCanvas');
  if (!wrap || !canvas) return;
  const rect = wrap.getBoundingClientRect();
  if (rect.width < 10 || rect.height < 10) return;
  cortex.width = rect.width;
  cortex.height = rect.height;
  cortex.dpr = Math.min(window.devicePixelRatio || 1, 2);
  canvas.width = Math.round(rect.width * cortex.dpr);
  canvas.height = Math.round(rect.height * cortex.dpr);
  cortex.needsRedraw = true;
  ensureCortexLoop();
}

// ===== Cortex Canvas Pointer Interaction =====
function bindCortexEvents() {
  const canvas = document.getElementById('cortexCanvas');
  if (!canvas) return;
  const tooltip = document.getElementById('graphTooltip');

  if (typeof ResizeObserver !== 'undefined') {
    new ResizeObserver(() => resizeCortexCanvas()).observe(document.getElementById('cortexStageWrap'));
  } else {
    window.addEventListener('resize', resizeCortexCanvas);
  }

  canvas.addEventListener('wheel', (ev) => {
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
  }, { passive: false });

  canvas.addEventListener('pointerdown', (ev) => {
    const rect = canvas.getBoundingClientRect();
    const sx = ev.clientX - rect.left;
    const sy = ev.clientY - rect.top;
    const g = screen2Graph(sx, sy);
    const hit = quadtreeFindNearest(cortex.nodes, g.x, g.y, 14 / Math.max(0.5, cortex.cam.k));
    cortex.dragMoved = false;
    if (hit) {
      cortex.dragNode = hit;
      hit.fx = hit.x;
      hit.fy = hit.y;
      cortex.alphaTarget = 0.25;
      cortex.alpha = Math.max(cortex.alpha, 0.35);
      canvas.setPointerCapture(ev.pointerId);
      canvas.classList.add('dragging');
      ensureCortexLoop();
    } else {
      cortex.panning = true;
      cortex.panStart = { sx, sy, cx: cortex.cam.x, cy: cortex.cam.y };
      canvas.setPointerCapture(ev.pointerId);
      canvas.classList.add('dragging');
    }
  });

  canvas.addEventListener('pointermove', (ev) => {
    const rect = canvas.getBoundingClientRect();
    const sx = ev.clientX - rect.left;
    const sy = ev.clientY - rect.top;
    const g = screen2Graph(sx, sy);
    cortex.pointerGraph = g;

    if (cortex.dragNode) {
      cortex.dragNode.fx = g.x;
      cortex.dragNode.fy = g.y;
      cortex.dragNode.x = g.x;
      cortex.dragNode.y = g.y;
      cortex.dragMoved = true;
      cortex.needsRedraw = true;
      ensureCortexLoop();
      return;
    }
    if (cortex.panning && cortex.panStart) {
      cortex.cam.x = cortex.panStart.cx + (sx - cortex.panStart.sx);
      cortex.cam.y = cortex.panStart.cy + (sy - cortex.panStart.sy);
      cortex.camTween = null;
      cortex.dragMoved = true;
      cortex.needsRedraw = true;
      ensureCortexLoop();
      return;
    }

    const hit = quadtreeFindNearest(cortex.nodes, g.x, g.y, 14 / Math.max(0.5, cortex.cam.k));
    if (hit !== cortex.hoveredNode) {
      cortex.hoveredNode = hit;
      canvas.classList.toggle('hover-node', Boolean(hit));
      cortex.needsRedraw = true;
      ensureCortexLoop();
    }
    if (hit) {
      tooltip.style.display = 'block';
      tooltip.style.left = `${Math.min(cortex.width - 270, sx + 14)}px`;
      tooltip.style.top = `${Math.max(8, sy - 12)}px`;
      setDom(
        tooltip,
        h('div', null,
          tierBadgeEl(hit.quarantined ? 'quarantined' : hit.tier),
          ' ',
          h('span', { class: 'mono' }, 'Q=' + Number(hit.q_value || 0).toFixed(2) + ' · deg=' + (hit.degree || 0))
        ),
        h('div', { style: 'margin-top:3px;font-weight:600;' }, hit.title || hit.id),
        (hit.pinned || hit.fx !== undefined)
          ? h('div', { class: 'muted mono', style: 'font-size:0.64rem;margin-top:2px;' }, 'PINNED')
          : null
      );
    } else {
      tooltip.style.display = 'none';
    }
  });

  canvas.addEventListener('pointerup', () => {
    canvas.classList.remove('dragging');
    if (cortex.dragNode) {
      const node = cortex.dragNode;
      cortex.dragNode = null;
      cortex.alphaTarget = 0;
      if (!cortex.dragMoved) {
        selectCortexNode(node);
      } else {
        node.pinned = true;
        showToast(`Pinned "${(node.title || node.id).slice(0, 26)}"`);
      }
      cortex.needsRedraw = true;
      ensureCortexLoop();
    }
    if (cortex.panning) {
      cortex.panning = false;
      cortex.panStart = null;
    }
  });

  canvas.addEventListener('dblclick', (ev) => {
    const rect = canvas.getBoundingClientRect();
    const g = screen2Graph(ev.clientX - rect.left, ev.clientY - rect.top);
    const hit = quadtreeFindNearest(cortex.nodes, g.x, g.y, 16 / Math.max(0.5, cortex.cam.k));
    if (!hit) {
      cortex.focusSet = null;
      fitCortexView(380);
      return;
    }
    const focus = new Set([hit.id]);
    const h1 = cortex.adj.get(hit.id) || [];
    for (const e1 of h1) {
      focus.add(e1.to);
      for (const e2 of (cortex.adj.get(e1.to) || [])) focus.add(e2.to);
    }
    cortex.focusSet = focus;
    selectCortexNode(hit);
    focusCortexNode(hit, 1.65, 420);
  });

  // Toolbar controls
  document.getElementById('btnCortexRecall').addEventListener('click', runCortexRecallWave);
  document.getElementById('cortexRecallInput').addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') runCortexRecallWave();
  });
  document.getElementById('btnCortexClearWave').addEventListener('click', clearCortexWave);
  document.getElementById('btnSyncBloodLayout').addEventListener('click', syncBloodLayout);
  document.getElementById('btnCortexReheat').addEventListener('click', () => {
    cortex.focusSet = null;
    cortex.alpha = 0.9;
    ensureCortexLoop();
  });
  document.getElementById('btnCortexFit').addEventListener('click', () => fitCortexView(380));
  document.getElementById('btnCortexReload').addEventListener('click', () => loadCortexSnapshot(true));
  document.getElementById('btnCortexDiscoverBridges').addEventListener('click', async () => {
    await discoverSerendipity(true);
    if (cortex.bridges.length) showToast(`Highlighted ${cortex.bridges.length} Serendipity Bridge arc(s)`);
    cortex.needsRedraw = true;
    ensureCortexLoop();
  });
  document.getElementById('btnCortexExportCanvas').addEventListener('click', () => downloadCanvasExport());
  document.getElementById('btnCortexExportBase').addEventListener('click', () => downloadBaseExport());
  document.getElementById('btnCloseDrawer').addEventListener('click', () => {
    document.getElementById('cortexDrawer').classList.remove('open');
    cortex.selectedNode = null;
    cortex.needsRedraw = true;
  });

  document.getElementById('cortexTierFilters').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-tier]');
    if (!btn) return;
    cortex.tierFilter = btn.getAttribute('data-tier');
    document.querySelectorAll('#cortexTierFilters .chip-btn').forEach(b => b.classList.toggle('active', b === btn));
    cortex.needsRedraw = true;
    ensureCortexLoop();
  });

  for (const [id, key] of [
    ['chkCortexHulls', 'showHulls'],
    ['chkCortexPhotons', 'showPhotons'],
    ['chkCortexBridges', 'showBridges'],
    ['chkCortexLabels', 'showLabels'],
  ]) {
    document.getElementById(id).addEventListener('change', (ev) => {
      cortex[key] = ev.target.checked;
      cortex.needsRedraw = true;
      ensureCortexLoop();
    });
  }

  document.getElementById('cortexAsOfSlider').addEventListener('input', (ev) => {
    const val = Number(ev.target.value);
    const label = document.getElementById('cortexAsOfLabel');
    if (val >= 100 || !cortex.timeRange.max) {
      cortex.asOfCutoff = null;
      label.textContent = 'now';
    } else {
      const ts = Math.round(cortex.timeRange.min + ((cortex.timeRange.max - cortex.timeRange.min) * val) / 100);
      cortex.asOfCutoff = ts;
      label.textContent = new Date(ts * 1000).toISOString().slice(0, 10);
    }
    cortex.needsRedraw = true;
    ensureCortexLoop();
  });
}

// ===== Live Recall Activation Wave =====
async function runCortexRecallWave() {
  const q = document.getElementById('cortexRecallInput').value.trim();
  if (!q) return;
  const resp = await apiFetch('/v1/recall/turbo', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      query_text: q,
      top_k: 8,
      session_id: 'cortex-wave',
      tags: [],
      as_of: cortex.asOfCutoff,
      include_peers: false,
      fusion: 'rrf',
      rrf_k: 60,
      ppr_damping: 0.85,
      ppr_iterations: 20,
      min_score: 0.0,
      prefer_blood: true,
    }),
  });
  if (!resp.ok) {
    showToast(`Turbo Recall failed: HTTP ${resp.status}`, true);
    return;
  }
  const data = await resp.json();
  const hits = data.hits || [];
  const hitIds = new Set(hits.map(h => h.engram_id));
  const hop1Ids = new Set();
  const hop2Ids = new Set();
  const activeEdgeKeys = new Set();

  for (const id of hitIds) {
    for (const e1 of (cortex.adj.get(id) || [])) {
      activeEdgeKeys.add(`${id}|${e1.to}`);
      if (!hitIds.has(e1.to)) hop1Ids.add(e1.to);
      for (const e2 of (cortex.adj.get(e1.to) || [])) {
        if (hitIds.has(e2.to) || hop1Ids.has(e2.to)) {
          activeEdgeKeys.add(`${e1.to}|${e2.to}`);
        } else {
          hop2Ids.add(e2.to);
        }
      }
    }
  }

  cortex.activation = {
    active: true,
    hits,
    hitIds,
    hop1Ids,
    hop2Ids,
    activeEdgeKeys,
    waveStart: performance.now(),
    engine: data.engine || 'rust',
    latencyMs: data.latency_ms || 0,
  };

  // Inject burst wave photons along activated paths
  seedPhotons();
  if (!REDUCED_MOTION) {
    for (const l of cortex.links) {
      if (activeEdgeKeys.has(`${l.source}|${l.target}`) || activeEdgeKeys.has(`${l.target}|${l.source}`)) {
        cortex.photons.push({ link: l, t: 0, speed: 0.014, isWave: true, color: '#22d3ee' });
        cortex.photons.push({ link: l, t: 0.5, speed: 0.014, isWave: true, color: '#fbbf24' });
      }
    }
  }

  const tel = document.getElementById('cortexRecallTelemetry');
  tel.style.display = 'inline-block';
  tel.textContent = `${String(data.engine || 'rust').toUpperCase()} · ${fmtLatency(data.latency_ms)} · ${hits.length} hits`;
  tel.className = String(data.engine || '').includes('blood') ? 'pill blood' : 'pill cyan';
  document.getElementById('btnCortexClearWave').style.display = 'inline-block';

  const card = document.getElementById('cortexActivationCard');
  card.style.display = 'block';
  document.getElementById('cortexWaveStats').textContent = `${fmtLatency(data.latency_ms)} · 1h:${hop1Ids.size} · 2h:${hop2Ids.size}`;
  const list = document.getElementById('cortexActivationList');
  if (!hits.length) {
    setDom(list, h('div', { class: 'muted small' }, 'No matches for this query.'));
  } else {
    setDom(list, hits.map((hitItem, idx) => h('div', { class: 'activation-item', 'data-jump-id': hitItem.engram_id },
      h('span', { style: 'min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' },
        h('strong', { style: 'color:#fbbf24;' }, '#' + (idx + 1)),
        ' ' + String(hitItem.content || hitItem.engram_id).slice(0, 52)
      ),
      h('span', { class: 'mono', style: 'color:#67e8f9;flex-shrink:0;' }, Number(hitItem.score || 0).toFixed(3))
    )));
  }

  list.querySelectorAll('[data-jump-id]').forEach(el => {
    el.addEventListener('click', () => {
      const target = cortex.nodeById.get(el.getAttribute('data-jump-id'));
      if (target) {
        selectCortexNode(target);
        focusCortexNode(target, 1.85, 380);
      }
    });
  });

  if (hits.length) {
    const topNode = cortex.nodeById.get(hits[0].engram_id);
    if (topNode) focusCortexNode(topNode, 1.35, 420);
  }
  cortex.needsRedraw = true;
  ensureCortexLoop();
}

function clearCortexWave() {
  cortex.activation.active = false;
  cortex.activation.hitIds = new Set();
  cortex.activation.hop1Ids = new Set();
  cortex.activation.hop2Ids = new Set();
  cortex.activation.activeEdgeKeys = new Set();
  cortex.focusSet = null;
  document.getElementById('cortexActivationCard').style.display = 'none';
  document.getElementById('cortexRecallTelemetry').style.display = 'none';
  document.getElementById('btnCortexClearWave').style.display = 'none';
  seedPhotons();
  cortex.needsRedraw = true;
  ensureCortexLoop();
}

// ===== Interactive Node Inspector Drawer =====
function extractWikilinks(text) {
  const out = [];
  const re = /\[\[([^\]|#]+)(?:[|#][^\]]*)?\]\]/g;
  let m;
  while ((m = re.exec(String(text || ''))) !== null) {
    out.push(m[1].trim());
  }
  return Array.from(new Set(out));
}

function selectCortexNode(node) {
  cortex.selectedNode = node;
  const drawer = document.getElementById('cortexDrawer');
  drawer.classList.add('open');
  document.getElementById('drawerTitle').textContent = node.title || node.id;
  setDom(
    document.getElementById('drawerBadges'),
    tierBadgeEl(node.quarantined ? 'quarantined' : node.tier),
    pillEl(node.status === 'trusted' ? 'live' : node.status === 'quarantined' ? 'danger' : 'warn', node.status || 'provisional'),
    pillEl('', node.privacy_tier || 'local_only')
  );

  const wikilinks = extractWikilinks(node.content_preview || node.title || '');
  const incident = cortex.adj.get(node.id) || [];
  const pinned = node.fx !== undefined && node.fy !== undefined;

  const body = document.getElementById('drawerBody');
  const edgeRows = incident.length
    ? incident.slice(0, 14).map(item => {
        const nb = cortex.nodeById.get(item.to);
        return h('div', { class: 'activation-item', 'data-nb-id': item.to },
          h('span', { style: 'min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' },
            pillEl('', item.edge.edge_type, 'font-size:0.62rem;'),
            ' ' + String(nb?.title || item.to).slice(0, 26)
          ),
          h('span', { class: 'mono muted' }, Number(item.edge.weight || 0).toFixed(2))
        );
      })
    : [h('span', { class: 'muted small' }, 'Isolated node — no edges yet.')];

  setDom(
    body,
    h('div', { class: 'drawer-kv' },
      drawerStatEl('Q-Value', Number(node.q_value || 0).toFixed(3), 'color:#2dd4bf'),
      drawerStatEl('Accesses', String(node.access_count || 0)),
      drawerStatEl('Cluster', '#' + (node.cluster_id ?? 0), 'color:#fbbf24')
    ),
    h('div', { class: 'side-box' },
      h('div', { class: 'muted small', style: 'margin-bottom:4px;' }, 'Content Preview'),
      h('div', { style: 'line-height:1.45;word-break:break-word;' }, node.content_preview || node.title || 'No preview available.')
    ),
    h('div', { class: 'side-box mono', style: 'font-size:0.68rem;' },
      h('div', null, 'id: ' + node.id),
      h('div', null, 'kind: ' + (node.kind || 'fact') + ' · imp: ' + (node.importance ?? '-')),
      node.vault_path ? h('div', null, 'vault: ' + node.vault_path) : null,
      h('div', null, 'created: ' + fmtAgeDays(node.created_at) + ' ago')
    ),
    (node.tags && node.tags.length)
      ? h('div', null,
          h('div', { class: 'muted small', style: 'margin-bottom:4px;' }, 'Tags'),
          node.tags.map(t => [pillEl('', '#' + t), ' '])
        )
      : null,
    wikilinks.length
      ? h('div', null,
          h('div', { class: 'muted small', style: 'margin-bottom:4px;' }, 'Wikilinks'),
          wikilinks.map(w => h('span', { class: 'drawer-link-chip', 'data-wikilink': w }, '[[' + w + ']]'))
        )
      : null,
    h('div', null,
      h('div', { class: 'muted small', style: 'margin-bottom:4px;' }, 'Typed Edges (' + incident.length + ')'),
      h('div', { style: 'display:flex;flex-direction:column;gap:4px;max-height:140px;overflow-y:auto;' }, edgeRows)
    ),
    h('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;' },
      h('button', { class: 'sec', id: 'drawerPinPos' }, pinned ? 'Unpin Position' : 'Pin Position'),
      h('button', { class: 'sec', id: 'drawerPinPerm' }, 'Pin Perm'),
      h('button', { class: 'sec', id: 'drawerPromoteLong' }, 'Promote Long'),
      h('button', { class: 'sec danger', id: 'drawerQuarantine' }, 'Quarantine'),
      h('button', { class: 'sec', id: 'drawerInspectFull' }, 'Full History'),
      h('button', { class: 'sec cyan', id: 'drawerFindBridges' }, 'Find Bridges')
    )
  );

  body.querySelectorAll('[data-nb-id]').forEach(el => {
    el.addEventListener('click', () => {
      const nb = cortex.nodeById.get(el.getAttribute('data-nb-id'));
      if (nb) { selectCortexNode(nb); focusCortexNode(nb, 1.65, 360); }
    });
  });
  body.querySelectorAll('[data-wikilink]').forEach(el => {
    el.addEventListener('click', () => {
      const wl = el.getAttribute('data-wikilink').toLowerCase();
      const match = cortex.nodes.find(n => (n.title || '').toLowerCase().includes(wl) || (n.vault_path || '').toLowerCase().includes(wl));
      if (match) { selectCortexNode(match); focusCortexNode(match, 1.65, 360); }
      else showToast(`No loaded node matches [[${el.getAttribute('data-wikilink')}]]`);
    });
  });

  document.getElementById('drawerPinPos').addEventListener('click', () => {
    if (node.fx !== undefined && node.fy !== undefined) {
      node.fx = undefined; node.fy = undefined; node.pinned = false;
      showToast('Node position unpinned');
    } else {
      node.fx = node.x; node.fy = node.y; node.pinned = true;
      showToast('Node position pinned');
    }
    selectCortexNode(node);
    cortex.needsRedraw = true;
    ensureCortexLoop();
  });
  document.getElementById('drawerPinPerm').addEventListener('click', async () => {
    await hardSwitch(node.id, 'perm', false);
    await loadCortexSnapshot(false);
    const refreshed = cortex.nodeById.get(node.id);
    if (refreshed) selectCortexNode(refreshed);
  });
  document.getElementById('drawerPromoteLong').addEventListener('click', async () => {
    await hardSwitch(node.id, 'long', false);
    await loadCortexSnapshot(false);
    const refreshed = cortex.nodeById.get(node.id);
    if (refreshed) selectCortexNode(refreshed);
  });
  document.getElementById('drawerQuarantine').addEventListener('click', async () => {
    await hardSwitch(node.id, 'temp', true);
    await loadCortexSnapshot(false);
    const refreshed = cortex.nodeById.get(node.id);
    if (refreshed) selectCortexNode(refreshed);
  });
  document.getElementById('drawerInspectFull').addEventListener('click', () => {
    switchTab('overview');
    openInspectorDetail(node.id);
  });
  document.getElementById('drawerFindBridges').addEventListener('click', async () => {
    await discoverSerendipity(true, [node.id]);
    showToast(`Found ${cortex.bridges.length} bridge(s) anchored on node`);
  });

  cortex.needsRedraw = true;
  ensureCortexLoop();
}

// ===== Spatial Canvas (JSON Canvas 1.0) =====
const spatial = {
  canvas: { nodes: [], edges: [] },
  pan: { x: 40, y: 40, k: 0.9 },
  dragCard: null,
  panning: false,
  start: null,
};

function resolveJcColor(c) {
  if (!c) return null;
  if (JC_COLOR_MAP[c]) return JC_COLOR_MAP[c];
  if (/^#[0-9a-fA-F]{6}$/.test(c)) return c;
  return null;
}

async function loadSpatialCanvas() {
  const groupBy = document.getElementById('canvasGroupBy').value;
  const resp = await apiFetch(`/v1/vault/canvas?group_by=${encodeURIComponent(groupBy)}&limit=200&include_edges=true&format=envelope`).catch(() => null);
  const badge = document.getElementById('canvasValidationBadge');
  if (!resp || !resp.ok) {
    badge.textContent = `HTTP ${resp ? resp.status : 'offline'}`;
    badge.className = 'pill warn';
    return;
  }
  const env = await resp.json();
  spatial.canvas = env.canvas || { nodes: [], edges: [] };
  const val = env.validation || {};
  badge.textContent = val.valid !== false ? 'spec: jsoncanvas-1.0 ✓' : 'spec: warnings';
  badge.className = val.valid !== false ? 'pill live' : 'pill warn';
  document.getElementById('canvasStats').textContent =
    `${val.group_count ?? 0} groups · ${(spatial.canvas.nodes || []).length} nodes · ${(spatial.canvas.edges || []).length} edges`;
  renderSpatialBoard();
  fitSpatialBoard();
}

function applySpatialTransform() {
  const world = document.getElementById('spatialWorld');
  if (world) world.style.transform = `translate(${spatial.pan.x}px, ${spatial.pan.y}px) scale(${spatial.pan.k})`;
}

function fitSpatialBoard() {
  const stage = document.getElementById('spatialStage');
  const nodes = spatial.canvas.nodes || [];
  if (!stage || !nodes.length) return;
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const n of nodes) {
    minX = Math.min(minX, n.x);
    minY = Math.min(minY, n.y);
    maxX = Math.max(maxX, n.x + (n.width || 240));
    maxY = Math.max(maxY, n.y + (n.height || 140));
  }
  const rect = stage.getBoundingClientRect();
  const w = Math.max(400, rect.width);
  const h = Math.max(300, rect.height);
  const pad = 42;
  const k = Math.max(0.22, Math.min(1.25, Math.min((w - pad * 2) / Math.max(100, maxX - minX), (h - pad * 2) / Math.max(100, maxY - minY))));
  spatial.pan.k = k;
  spatial.pan.x = (w - (maxX - minX) * k) * 0.5 - minX * k;
  spatial.pan.y = (h - (maxY - minY) * k) * 0.5 - minY * k;
  applySpatialTransform();
}

function edgeAnchor(node, side) {
  const x = node.x, y = node.y, w = node.width || 240, h = node.height || 140;
  if (side === 'top') return { x: x + w * 0.5, y };
  if (side === 'bottom') return { x: x + w * 0.5, y: y + h };
  if (side === 'left') return { x, y: y + h * 0.5 };
  return { x: x + w, y: y + h * 0.5 };
}

function renderSpatialEdges() {
  const svg = document.getElementById('spatialEdgesSvg');
  if (!svg) return;
  const nodes = spatial.canvas.nodes || [];
  const byId = new Map(nodes.map(n => [n.id, n]));
  const off = 4000;
  const frag = document.createDocumentFragment();
  frag.appendChild(
    svgEl('defs', null,
      svgEl('marker', { id: 'jcArrow', markerWidth: 10, markerHeight: 7, refX: 8, refY: 3.5, orient: 'auto' },
        svgEl('polygon', { points: '0 0, 10 3.5, 0 7', fill: '#67e8f9' })
      )
    )
  );
  for (const e of (spatial.canvas.edges || [])) {
    const fn = byId.get(e.fromNode);
    const tn = byId.get(e.toNode);
    if (!fn || !tn) continue;
    const p1 = edgeAnchor(fn, e.fromSide || 'right');
    const p2 = edgeAnchor(tn, e.toSide || 'left');
    const col = resolveJcColor(e.color) || 'rgba(103,232,249,0.58)';
    const mx = (p1.x + p2.x) * 0.5;
    const path = 'M ' + (p1.x + off) + ' ' + (p1.y + off) + ' C ' + (mx + off) + ' ' + (p1.y + off) + ', ' + (mx + off) + ' ' + (p2.y + off) + ', ' + (p2.x + off) + ' ' + (p2.y + off);
    frag.appendChild(svgEl('path', { d: path, fill: 'none', stroke: col, 'stroke-width': 2, 'marker-end': 'url(#jcArrow)' }));
    if (e.label) {
      frag.appendChild(svgEl('text', {
        x: mx + off,
        y: (p1.y + p2.y) * 0.5 + off - 6,
        fill: '#cbd5e1',
        'font-size': 11,
        'font-family': 'ui-monospace, monospace',
        'text-anchor': 'middle',
      }, e.label));
    }
  }
  svg.replaceChildren(frag);
}

function renderSpatialBoard() {
  const gLayer = document.getElementById('spatialGroupsLayer');
  const cLayer = document.getElementById('spatialCardsLayer');
  if (!gLayer || !cLayer) return;
  gLayer.replaceChildren();
  cLayer.replaceChildren();
  for (const n of (spatial.canvas.nodes || [])) {
    const col = resolveJcColor(n.color);
    if (n.type === 'group') {
      const el = document.createElement('div');
      el.className = 'jc-group';
      el.style.left = `${n.x}px`;
      el.style.top = `${n.y}px`;
      el.style.width = `${n.width}px`;
      el.style.height = `${n.height}px`;
      if (col) {
        el.style.borderColor = col + '88';
        el.style.background = col + '12';
      }
      if (n.label) {
        const lbl = document.createElement('div');
        lbl.className = 'jc-group-label';
        lbl.textContent = n.label;
        if (col) lbl.style.color = col;
        el.appendChild(lbl);
      }
      gLayer.appendChild(el);
      continue;
    }

    const card = document.createElement('div');
    card.className = 'jc-card';
    card.dataset.nodeId = n.id;
    card.style.left = `${n.x}px`;
    card.style.top = `${n.y}px`;
    card.style.width = `${n.width || 280}px`;
    card.style.height = `${n.height || 140}px`;
    if (col) card.style.borderTop = `3px solid ${col}`;

    const t = document.createElement('div');
    t.className = 'jc-card-type';
    t.textContent = n.type === 'file' ? `NOTE · ${n.file || ''}` : n.type === 'link' ? 'LINK' : 'TEXT CARD';
    card.appendChild(t);

    const body = document.createElement('div');
    body.className = 'jc-card-body';
    if (n.type === 'link') {
      const clean = safeHref(n.url);
      if (clean) {
        const a = document.createElement('a');
        a.href = clean;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.style.color = '#67e8f9';
        a.textContent = clean;
        body.appendChild(a);
      } else {
        body.textContent = String(n.url || '');
      }
    } else {
      body.textContent = n.type === 'file' ? (n.file || '') : (n.text || '');
    }
    card.appendChild(body);
    cLayer.appendChild(card);
  }
  renderSpatialEdges();
}

function bindSpatialCanvasEvents() {
  const stage = document.getElementById('spatialStage');
  if (!stage) return;

  stage.addEventListener('pointerdown', (ev) => {
    const cardEl = ev.target.closest('.jc-card');
    if (cardEl) {
      const node = (spatial.canvas.nodes || []).find(n => n.id === cardEl.dataset.nodeId);
      if (node) {
        spatial.dragCard = { el: cardEl, node, sx: ev.clientX, sy: ev.clientY, ox: node.x, oy: node.y };
        stage.setPointerCapture(ev.pointerId);
      }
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
      d.el.style.left = `${d.node.x}px`;
      d.el.style.top = `${d.node.y}px`;
      renderSpatialEdges();
      return;
    }
    if (spatial.panning && spatial.start) {
      spatial.pan.x = spatial.start.px + (ev.clientX - spatial.start.sx);
      spatial.pan.y = spatial.start.py + (ev.clientY - spatial.start.sy);
      applySpatialTransform();
    }
  });

  stage.addEventListener('pointerup', () => {
    spatial.dragCard = null;
    spatial.panning = false;
    stage.classList.remove('panning');
  });

  stage.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    const factor = ev.deltaY < 0 ? 1.12 : 1 / 1.12;
    spatial.pan.k = Math.max(0.2, Math.min(2.2, spatial.pan.k * factor));
    applySpatialTransform();
  }, { passive: false });

  document.getElementById('canvasGroupBy').addEventListener('change', loadSpatialCanvas);
  document.getElementById('btnCanvasReload').addEventListener('click', loadSpatialCanvas);
  document.getElementById('btnCanvasFit').addEventListener('click', fitSpatialBoard);
  document.getElementById('btnCanvasDownload').addEventListener('click', () => {
    downloadBlob(JSON.stringify(spatial.canvas, null, 2), 'HiveCortex.canvas', 'application/json');
    showToast('Downloaded HiveCortex.canvas');
  });
  document.getElementById('btnCanvasAddNote').addEventListener('click', () => {
    const id = Array.from(crypto.getRandomValues(new Uint8Array(8))).map(b => b.toString(16).padStart(2, '0')).join('');
    spatial.canvas.nodes.push({
      id,
      type: 'text',
      x: Math.round((-spatial.pan.x / spatial.pan.k + 120) / 10) * 10,
      y: Math.round((-spatial.pan.y / spatial.pan.k + 80) / 10) * 10,
      width: 280,
      height: 130,
      color: '3',
      text: 'New Hive Mind Cortex note card — click Import .canvas to save to memory.',
    });
    renderSpatialBoard();
  });
  document.getElementById('btnCanvasImport').addEventListener('click', () => {
    const box = document.getElementById('canvasImportBox');
    box.style.display = box.style.display === 'none' ? 'block' : 'none';
    document.getElementById('canvasImportInput').value = JSON.stringify(spatial.canvas, null, 2);
  });
  document.getElementById('btnCanvasCancelImport').addEventListener('click', () => {
    document.getElementById('canvasImportBox').style.display = 'none';
  });
  document.getElementById('btnCanvasDoImport').addEventListener('click', async () => {
    const msg = document.getElementById('canvasImportMsg');
    let parsed;
    try { parsed = JSON.parse(document.getElementById('canvasImportInput').value); }
    catch { msg.textContent = 'Invalid JSON'; msg.style.color = '#f87171'; return; }
    const resp = await apiFetch('/v1/vault/canvas', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ canvas: parsed, import_text_nodes: true, import_edges: true }),
    });
    if (!resp.ok) {
      msg.textContent = `HTTP ${resp.status}: ${await resp.text()}`;
      msg.style.color = '#f87171';
      return;
    }
    const res = await resp.json();
    msg.textContent = `Imported ${res.imported_nodes} nodes, ${res.imported_edges} edges.`;
    msg.style.color = '#4ade80';
    await loadCortexSnapshot(false);
    await loadSpatialCanvas();
  });
}

async function downloadCanvasExport() {
  const resp = await apiFetch('/v1/vault/canvas?group_by=tier&limit=500&format=json');
  if (!resp.ok) { showToast(`Canvas export HTTP ${resp.status}`, true); return; }
  downloadBlob(await resp.text(), 'HiveCortex.canvas', 'application/json');
  showToast('Downloaded HiveCortex.canvas');
}

// ===== Bases Explorer (Obsidian Bases .base) =====
const basesState = {
  yaml: '',
  filename: 'HiveCortex.base',
  views: [],
  sortKey: 'q_value',
  sortDir: 'DESC',
  viewMode: 'table',
};

async function loadBasesExplorer() {
  const preset = document.getElementById('basesPreset').value;
  const resp = await apiFetch(`/v1/vault/bases?preset=${encodeURIComponent(preset)}&format=envelope`).catch(() => null);
  if (resp && resp.ok) {
    const data = await resp.json();
    basesState.yaml = data.yaml || '';
    basesState.filename = data.filename || 'HiveCortex.base';
    basesState.views = data.views || [];
    document.getElementById('basesSpecBadge').textContent = `${data.spec || 'obsidian-bases-1.0'} ✓`;
    document.getElementById('basesYamlPreview').textContent = basesState.yaml || '(empty)';
    setDom(document.getElementById('basesViewsStrip'), (basesState.views || []).map(v => pillEl('cyan', v)));
  }
  if (!cortex.nodes.length) await loadCortexSnapshot(false);
  renderBasesData();
}

function renderBasesData() {
  const q = document.getElementById('basesFilterInput').value.trim().toLowerCase();
  const tier = document.getElementById('basesTierFilter').value;
  const rows = cortex.nodes.filter(n => {
    if (tier !== 'all') {
      if (tier === 'quarantined' ? !n.quarantined : n.tier !== tier) return false;
    }
    if (!q) return true;
    return [n.title, n.content_preview, n.tier, n.kind, n.vault_path, ...(n.tags || [])]
      .join(' ').toLowerCase().includes(q);
  });

  const sk = basesState.sortKey;
  const mul = basesState.sortDir === 'ASC' ? 1 : -1;
  rows.sort((a, b) => {
    const va = a[sk] ?? '';
    const vb = b[sk] ?? '';
    if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * mul;
    return String(va).localeCompare(String(vb)) * mul;
  });

  document.getElementById('basesCountBadge').textContent = `${rows.length} rows`;

  const tbody = document.getElementById('basesRows');
  if (!rows.length) {
    setDom(tbody, h('tr', null, h('td', { colspan: '8', class: 'muted' }, 'No engrams match current Bases filter.')));
  } else {
    setDom(tbody, rows.slice(0, 200).map(n => h('tr', null,
      h('td', null,
        h('strong', null, String(n.title || n.id).slice(0, 56)),
        h('div', { class: 'muted mono small' }, n.vault_path || n.id.slice(0, 12))
      ),
      h('td', null, tierBadgeEl(n.quarantined ? 'quarantined' : n.tier)),
      h('td', null, pillEl(n.status === 'trusted' ? 'live' : n.status === 'quarantined' ? 'danger' : 'warn', n.status || 'provisional')),
      h('td', { class: 'mono' }, qbarEl(n.q_value), Number(n.q_value || 0).toFixed(3)),
      h('td', { class: 'mono' }, String(n.access_count || 0)),
      h('td', { class: 'mono' }, '#' + (n.cluster_id ?? 0)),
      h('td', { class: 'mono' }, fmtAgeDays(n.created_at)),
      h('td', null, (n.tags || []).slice(0, 4).map(t => [pillEl('', '#' + t), ' ']))
    )));
  }

  const kanban = document.getElementById('basesKanbanWrap');
  const order = ['perm', 'long', 'medium', 'short', 'temp', 'quarantined'];
  setDom(kanban, order.map(t => {
    const colRows = rows.filter(n => t === 'quarantined' ? n.quarantined : (!n.quarantined && n.tier === t));
    return h('div', { class: 'kanban-col' },
      h('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;' },
        tierBadgeEl(t, t.toUpperCase()),
        pillEl('', String(colRows.length))
      ),
      colRows.length
        ? colRows.slice(0, 30).map(n => h('div', { class: 'kanban-item' },
            h('div', { style: 'font-weight:600;margin-bottom:3px;' }, String(n.title || n.id).slice(0, 48)),
            h('div', { class: 'mono muted', style: 'font-size:0.66rem;' },
              'Q=' + Number(n.q_value || 0).toFixed(2) + ' · acc=' + (n.access_count || 0) + ' · c#' + (n.cluster_id ?? 0)
            )
          ))
        : h('div', { class: 'muted small' }, 'Empty')
    );
  }));
}

async function downloadBaseExport() {
  if (!basesState.yaml) {
    const resp = await apiFetch('/v1/vault/bases?preset=all&format=yaml');
    if (!resp.ok) { showToast(`Bases export HTTP ${resp.status}`, true); return; }
    basesState.yaml = await resp.text();
  }
  downloadBlob(basesState.yaml, basesState.filename || 'HiveCortex.base', 'text/yaml');
  showToast(`Downloaded ${basesState.filename || 'HiveCortex.base'}`);
}

function bindBasesEvents() {
  document.getElementById('basesPreset').addEventListener('change', loadBasesExplorer);
  document.getElementById('basesFilterInput').addEventListener('input', renderBasesData);
  document.getElementById('basesTierFilter').addEventListener('change', renderBasesData);
  document.getElementById('btnBasesViewTable').addEventListener('click', () => {
    basesState.viewMode = 'table';
    document.getElementById('basesTableWrap').style.display = 'block';
    document.getElementById('basesKanbanWrap').style.display = 'none';
    document.getElementById('btnBasesViewTable').classList.add('active-toggle');
    document.getElementById('btnBasesViewKanban').classList.remove('active-toggle');
  });
  document.getElementById('btnBasesViewKanban').addEventListener('click', () => {
    basesState.viewMode = 'kanban';
    document.getElementById('basesTableWrap').style.display = 'none';
    document.getElementById('basesKanbanWrap').style.display = 'grid';
    document.getElementById('btnBasesViewKanban').classList.add('active-toggle');
    document.getElementById('btnBasesViewTable').classList.remove('active-toggle');
  });
  document.getElementById('btnBasesToggleYaml').addEventListener('click', () => {
    const w = document.getElementById('basesYamlWrap');
    w.style.display = w.style.display === 'none' ? 'block' : 'none';
  });
  document.getElementById('btnBasesCopyYaml').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(basesState.yaml); showToast('Copied .base YAML'); }
    catch { showToast('Clipboard unavailable', true); }
  });
  document.getElementById('btnBasesDownload').addEventListener('click', downloadBaseExport);
  document.querySelectorAll('#pane-bases th.sortable').forEach(th => {
    th.addEventListener('click', () => {
      const k = th.getAttribute('data-sort');
      if (basesState.sortKey === k) basesState.sortDir = basesState.sortDir === 'ASC' ? 'DESC' : 'ASC';
      else { basesState.sortKey = k; basesState.sortDir = 'DESC'; }
      renderBasesData();
    });
  });
}

// ===== Review Inbox & Guard-Bee Quarantine =====
let inboxCategory = 'all';

async function loadInboxTab() {
  const status = document.getElementById('inboxStatusFilter').value;
  const resp = await apiFetch(`/v1/inbox?category=${encodeURIComponent(inboxCategory)}&status=${encodeURIComponent(status)}&limit=50`).catch(() => null);
  const el = document.getElementById('inboxList');
  if (!resp || !resp.ok) {
    setDom(el, h('div', { class: 'muted small' }, 'Review Inbox unavailable (HTTP ' + (resp ? resp.status : 'offline') + ').'));
    refreshQuarantinePanel();
    return;
  }
  const data = await resp.json();
  const total = data.total ?? (data.items || []).length;
  const unread = data.unread ?? total;
  document.getElementById('statInbox').textContent = String(unread);
  document.getElementById('tabInboxBadge').textContent = String(unread);

  const items = data.items || [];
  if (!items.length) {
    setDom(el, h('div', { class: 'muted small' }, 'Review Inbox queue is clear for this filter.'));
  } else {
    setDom(el, items.map(it => {
      const isQuar = it.category === 'contradiction' || (it.payload && it.payload.quarantined);
      const actions = it.allowed_actions || ['approve', 'promote', 'snooze', 'reject'];
      const conf = Math.round(Math.max(0, Math.min(1, it.confidence || 0)) * 100);
      const engIds = it.engram_ids || [];
      return h('div', { class: 'inbox-card' + (isQuar ? ' quarantine-flag' : '') },
        h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;' },
          h('div', null,
            pillEl(it.category === 'discovery' ? 'purple' : it.category === 'contradiction' ? 'danger' : 'cyan', it.category),
            ' ',
            pillEl(it.status === 'accepted' ? 'live' : it.status === 'rejected' ? 'danger' : 'warn', it.status),
            ' ',
            h('strong', { style: 'margin-left:5px;' }, it.title)
          ),
          h('span', { class: 'mono small muted' }, 'conf ' + conf + '% · sha:' + String(it.evidence_sha256 || '').slice(0, 10))
        ),
        qbarEl(conf / 100, 'width:100%;height:4px;margin:6px 0;'),
        h('div', { class: 'small', style: 'line-height:1.42;color:#cbd5e1;' }, it.summary),
        h('div', { class: 'row', style: 'margin-top:8px;margin-bottom:0;justify-content:space-between;' },
          h('span', { class: 'mono muted small' },
            'engrams: ',
            engIds.length ? engIds.map(id => h('span', { class: 'drawer-link-chip', 'data-inbox-jump': id }, String(id).slice(0, 10))) : 'none'
          ),
          (it.status === 'pending' || it.status === 'snoozed')
            ? h('div', { style: 'display:flex;gap:5px;flex-wrap:wrap;' },
                actions.includes('promote') ? h('button', { class: 'sec good', 'data-inbox-id': it.id, 'data-inbox-act': 'promote', 'data-tier': 'long' }, 'Promote Long') : null,
                actions.includes('approve') ? h('button', { class: 'sec good', 'data-inbox-id': it.id, 'data-inbox-act': 'approve' }, 'Approve') : null,
                actions.includes('snooze') ? h('button', { class: 'sec', 'data-inbox-id': it.id, 'data-inbox-act': 'snooze' }, 'Defer 24h') : null,
                actions.includes('reject') ? h('button', { class: 'sec danger', 'data-inbox-id': it.id, 'data-inbox-act': 'reject' }, 'Reject') : null,
                actions.includes('dismiss') ? h('button', { class: 'sec', 'data-inbox-id': it.id, 'data-inbox-act': 'dismiss' }, 'Dismiss') : null
              )
            : null
        )
      );
    }));
  }

  el.querySelectorAll('[data-inbox-id]').forEach(btn => {
    btn.addEventListener('click', () => decideInboxItem(
      btn.getAttribute('data-inbox-id'),
      btn.getAttribute('data-inbox-act'),
      btn.getAttribute('data-tier') || undefined
    ));
  });
  el.querySelectorAll('[data-inbox-jump]').forEach(chip => {
    chip.addEventListener('click', () => {
      const target = cortex.nodeById.get(chip.getAttribute('data-inbox-jump'));
      switchTab('cortex');
      if (target) { selectCortexNode(target); focusCortexNode(target, 1.75, 380); }
    });
  });

  refreshQuarantinePanel();
}

async function decideInboxItem(id, action, targetTier) {
  const payload = { action, reason: `owner_${action}_via_cortex_ui` };
  if (action === 'snooze') payload.snooze_seconds = 86400;
  if (action === 'promote' && targetTier) payload.target_tier = targetTier;
  const resp = await apiFetch(`/v1/inbox/${encodeURIComponent(id)}/decide`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    showToast(`Inbox decision HTTP ${resp.status}: ${await resp.text()}`, true);
    return;
  }
  const res = await resp.json();
  showToast(`Inbox item ${res.new_status} (${res.action})`);
  await loadInboxTab();
  await loadCortexSnapshot(false);
}

function refreshQuarantinePanel() {
  const el = document.getElementById('quarantineList');
  const badge = document.getElementById('quarantineCountBadge');
  if (!el || !badge) return;
  const qNodes = cortex.nodes.filter(n => n.quarantined);
  badge.textContent = String(qNodes.length);
  if (!qNodes.length) {
    setDom(el, h('div', { class: 'muted small' }, 'Zero quarantined memories — Guard-Bee perimeter clean.'));
  } else {
    setDom(el, qNodes.map(n => h('div', { class: 'inbox-card quarantine-flag' },
      h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:6px;' },
        tierBadgeEl('quarantined', 'QUARANTINED'),
        h('span', { class: 'mono muted small' }, String(n.id).slice(0, 12))
      ),
      h('div', { class: 'small', style: 'margin-top:5px;' }, String(n.content_preview || n.title || '').slice(0, 180)),
      h('div', { class: 'row', style: 'margin-top:7px;margin-bottom:0;' },
        h('button', { class: 'sec good', 'data-quar-restore': n.id }, 'Restore'),
        h('button', { class: 'sec', 'data-quar-inspect': n.id }, 'Inspect')
      )
    )));
  }

  el.querySelectorAll('[data-quar-restore]').forEach(btn => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-quar-restore');
      await apiFetch(`/v1/engrams/${encodeURIComponent(id)}/restore`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ actor: 'ui-operator', reason: 'cortex_quarantine_restore' }),
      });
      await loadCortexSnapshot(false);
      await loadInboxTab();
      showToast('Memory restored from quarantine');
    });
  });
  el.querySelectorAll('[data-quar-inspect]').forEach(btn => {
    btn.addEventListener('click', () => {
      switchTab('overview');
      openInspectorDetail(btn.getAttribute('data-quar-inspect'));
    });
  });
}

function bindInboxEvents() {
  document.getElementById('inboxStatusFilter').addEventListener('change', loadInboxTab);
  document.getElementById('btnInboxRefresh').addEventListener('click', loadInboxTab);
  document.getElementById('inboxCategoryFilters').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-cat]');
    if (!btn) return;
    inboxCategory = btn.getAttribute('data-cat');
    document.querySelectorAll('#inboxCategoryFilters .chip-btn').forEach(b => b.classList.toggle('active', b === btn));
    loadInboxTab();
  });
}

// ===== Recall Lab, Blood Status, Serendipity & Vault Sync =====
async function refreshBloodStatus() {
  const resp = await apiFetch('/v1/blood/status').catch(() => null);
  const badge = document.getElementById('bloodBadge');
  const panel = document.getElementById('bloodTelemetryPanel');
  if (!resp || !resp.ok) {
    if (badge) { badge.textContent = 'BLOOD: rust-fallback'; badge.className = 'pill'; }
    if (panel) setDom(panel, h('div', { class: 'muted small' }, 'Blood status endpoint unavailable (running Rust core).'));
    return;
  }
  const st = await resp.json();
  lastBloodStatus = st;
  const isBlood = st.active_backend === 'blood';
  if (badge) {
    const avg = st.stats ? fmtLatency(st.stats.avg_latency_ms || 0) : '-';
    badge.textContent = isBlood ? `BLOOD: ACTIVE (${avg})` : 'BLOOD: RUST FALLBACK';
    badge.className = isBlood ? 'pill blood' : 'pill cyan';
  }
  if (panel) {
    const s = st.stats || {};
    setDom(panel,
      h('div', { class: 'row', style: 'margin-bottom:8px;' },
        pillEl(isBlood ? 'blood' : 'cyan', 'backend: ' + st.active_backend),
        pillEl('live', 'self-test: ' + (st.self_test_passed ? 'PASS' : 'FAIL')),
        pillEl('', st.protocol || 'ndjson-v1')
      ),
      h('div', { class: 'side-box mono small', style: 'line-height:1.6;' },
        h('div', null, 'engine: ' + st.engine + ' v' + st.engine_version),
        h('div', null, 'compiler: ' + (st.blood_compiler_version || 'unknown')),
        h('div', null, 'sha256: ' + String(st.accelerator_sha256 || 'n/a').slice(0, 24) + '...'),
        st.fallback_reason ? h('div', { style: 'color:#fbbf24;' }, 'fallback: ' + st.fallback_reason) : null
      ),
      h('div', { style: 'display:flex;gap:4px;flex-wrap:wrap;margin:8px 0;' },
        (st.capabilities || []).map(c => pillEl('cyan', c))
      ),
      h('div', { class: 'grid', style: 'margin-bottom:0;grid-template-columns:repeat(3,1fr);' },
        drawerStatEl('Requests', String(s.requests ?? 0)),
        drawerStatEl('Reranks', String(s.reranks ?? 0)),
        drawerStatEl('Layouts', String(s.layouts ?? 0)),
        drawerStatEl('Hamming', String(s.batch_hamming ?? 0)),
        drawerStatEl('Cosine i8', String(s.batch_cosine_i8 ?? 0)),
        drawerStatEl('Avg RPC', fmtLatency(s.avg_latency_ms || 0), 'color:#fbbf24')
      )
    );
  }
}

async function runLabRecall() {
  const q = document.getElementById('labQueryInput').value.trim();
  if (!q) return;
  const fusion = document.getElementById('labFusionSelect').value;
  const topK = Number(document.getElementById('labTopK').value) || 10;
  const preferBlood = document.getElementById('labPreferBlood').checked;
  const weights = {
    vector: Number(document.getElementById('wVec').value) / 100,
    bm25: Number(document.getElementById('wBm25').value) / 100,
    graph_ppr: Number(document.getElementById('wPpr').value) / 100,
    q_utility: Number(document.getElementById('wQ').value) / 100,
    recency: Number(document.getElementById('wRec').value) / 100,
  };
  const resp = await apiFetch('/v1/recall/turbo', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      query_text: q,
      top_k: topK,
      session_id: 'recall-lab',
      tags: [],
      as_of: null,
      include_peers: false,
      fusion,
      rrf_k: 60,
      ppr_damping: 0.85,
      ppr_iterations: 20,
      min_score: 0.0,
      prefer_blood: preferBlood,
      weights,
    }),
  });
  const container = document.getElementById('labHitsContainer');
  if (!resp.ok) {
    setDom(container, h('div', { class: 'muted small' }, 'Turbo Recall HTTP ' + resp.status + ': ' + await resp.text()));
    return;
  }
  const data = await resp.json();
  const eng = String(data.engine || 'rust');
  const badge = document.getElementById('labEngineBadge');
  badge.textContent = `${eng.toUpperCase()} · ${fmtLatency(data.latency_ms)}`;
  badge.className = eng.includes('blood') ? 'pill blood' : 'pill cyan';

  const ce = data.candidates_evaluated || {};
  const strip = document.getElementById('labTelemetryStrip');
  strip.style.display = 'grid';
  setDom(strip,
    drawerStatEl('Engine', eng.toUpperCase(), 'color:#fbbf24'),
    drawerStatEl('Latency', fmtLatency(data.latency_ms), 'color:#22d3ee'),
    drawerStatEl('FTS5 BM25', String(ce.fts5_bm25 ?? 0)),
    drawerStatEl('HNSW Vec', String(ce.hnsw_vector ?? 0)),
    drawerStatEl('PPR Exp', String(ce.ppr_expanded ?? 0)),
    drawerStatEl('Union', String(ce.union_total ?? 0))
  );

  const hits = data.hits || [];
  if (!hits.length) {
    setDom(container, h('div', { class: 'muted small' }, 'No hits returned.'));
  } else {
    setDom(container, hits.map((hitItem, i) => {
      const c = hitItem.contributions || {};
      const sum = Math.max(0.0001, (c.vector || 0) + (c.bm25 || 0) + (c.graph_ppr || 0) + (c.recency || 0) + (c.q_utility || 0));
      const pct = (v) => Math.max(0, Math.round(((v || 0) / sum) * 100));
      const rk = hitItem.ranks || {};
      return h('div', { class: 'inbox-card', style: 'padding:9px 11px;' },
        h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;' },
          h('div', null,
            h('strong', { style: 'color:#fbbf24;' }, '#' + (i + 1)),
            ' ',
            tierBadgeEl(hitItem.tier),
            ' ',
            h('span', { class: 'mono small muted' }, 'id=' + String(hitItem.engram_id).slice(0, 12))
          ),
          h('span', { class: 'mono', style: 'color:#67e8f9;font-weight:700;' }, 'score=' + Number(hitItem.score || 0).toFixed(4))
        ),
        h('div', { class: 'small', style: 'margin:4px 0;' }, String(hitItem.content || '').slice(0, 180)),
        h('div', { class: 'score-bar-stack', title: 'Vector / BM25 / PPR / Recency / Q-Utility' },
          h('span', { class: 'seg-vec', style: 'width:' + pct(c.vector) + '%' }),
          h('span', { class: 'seg-bm25', style: 'width:' + pct(c.bm25) + '%' }),
          h('span', { class: 'seg-ppr', style: 'width:' + pct(c.graph_ppr) + '%' }),
          h('span', { class: 'seg-rec', style: 'width:' + pct(c.recency) + '%' }),
          h('span', { class: 'seg-q', style: 'width:' + pct(c.q_utility) + '%' })
        ),
        h('div', { class: 'mono muted', style: 'font-size:0.65rem;display:flex;gap:8px;flex-wrap:wrap;' },
          msgSpan('#22d3ee', 'vec:' + Number(c.vector || 0).toFixed(3) + ' (#' + (rk.vector ?? '-') + ')'),
          msgSpan('#f59e0b', 'bm25:' + Number(c.bm25 || 0).toFixed(3) + ' (#' + (rk.bm25 ?? '-') + ')'),
          msgSpan('#a855f7', 'ppr:' + Number(c.graph_ppr || 0).toFixed(3) + ' (#' + (rk.graph_ppr ?? '-') + ')'),
          msgSpan('#22c55e', 'rec:' + Number(c.recency || 0).toFixed(3)),
          msgSpan('#38bdf8', 'q:' + Number(c.q_utility || 0).toFixed(3))
        )
      );
    }));
  }
}

async function loadSerendipity() {
  const resp = await apiFetch('/v1/serendipity?mode=all&limit=12&min_score=0.35').catch(() => null);
  if (!resp || !resp.ok) return;
  const data = await resp.json();
  serendipityBridges = data.bridges || [];
  cortex.bridges = serendipityBridges;
  renderSerendipityCards();
}

async function discoverSerendipity(silentToast = false, anchorIds = []) {
  const resp = await apiFetch('/v1/serendipity', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      anchor_ids: anchorIds,
      limit: 12,
      min_bridge_distance: 2,
      enqueue_to_inbox: false,
    }),
  }).catch(() => null);
  if (!resp || !resp.ok) {
    if (!silentToast) showToast(`Serendipity HTTP ${resp ? resp.status : 'offline'}`, true);
    return;
  }
  const data = await resp.json();
  serendipityBridges = data.bridges || [];
  cortex.bridges = serendipityBridges;
  renderSerendipityCards();
  cortex.needsRedraw = true;
  ensureCortexLoop();
}

function renderSerendipityCards() {
  const el = document.getElementById('serendipityList');
  if (!el) return;
  if (!serendipityBridges.length) {
    setDom(el, h('div', { class: 'muted small' }, 'No cross-cluster bridges discovered yet. Add more memories across clusters or click "Discover Bridges".'));
  } else {
    setDom(el, serendipityBridges.map((b, idx) => h('div', { class: 'bridge-card' },
      h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;' },
        h('div', null,
          pillEl('purple', b.mode || 'bridge'), ' ',
          pillEl('cyan', 'C#' + (b.source_cluster ?? '?') + ' ↔ C#' + (b.target_cluster ?? '?')), ' ',
          pillEl('warn', 'dist ' + (b.graph_distance ?? '-'))
        ),
        h('span', { class: 'mono', style: 'color:#fcd34d;font-weight:700;' }, 'score=' + Number(b.score || 0).toFixed(3))
      ),
      h('div', { style: 'font-weight:700;margin-top:5px;font-size:0.8rem;' }, b.title),
      h('div', { class: 'small muted', style: 'margin-top:2px;' }, b.why_now || b.summary),
      h('div', { style: 'margin-top:5px;display:flex;gap:4px;flex-wrap:wrap;' },
        (b.shared_terms || []).map(t => pillEl('', t))
      ),
      (b.evidence || []).map(ev => h('div', { class: 'quote-box' },
        h('span', { class: 'mono muted' }, String(ev.engram_id).slice(0, 10) + ' [' + ev.tier + ']: '),
        String(ev.quote || '').slice(0, 160)
      )),
      h('div', { class: 'row', style: 'margin-top:7px;margin-bottom:0;justify-content:space-between;' },
        h('span', { class: 'muted', style: 'font-size:0.65rem;' }, (b.limitations || [])[0] || 'Static discovery — unverified compatibility.'),
        h('button', { class: 'sec cyan', 'data-bridge-idx': String(idx) }, 'View in Graph')
      )
    )));
  }

  el.querySelectorAll('[data-bridge-idx]').forEach(btn => {
    btn.addEventListener('click', () => {
      const br = serendipityBridges[Number(btn.getAttribute('data-bridge-idx'))];
      if (!br || !(br.evidence || []).length) return;
      cortex.bridges = [br, ...serendipityBridges.filter(x => x.id !== br.id)];
      cortex.showBridges = true;
      document.getElementById('chkCortexBridges').checked = true;
      switchTab('cortex');
      const target = cortex.nodeById.get(br.evidence[0].engram_id);
      if (target) { selectCortexNode(target); focusCortexNode(target, 1.3, 420); }
    });
  });
}

async function runVaultSync() {
  const vaultPath = document.getElementById('vaultPathInput').value.trim();
  const out = document.getElementById('vaultSyncResult');
  if (!vaultPath) { out.textContent = 'Enter a vault path under --import-dir.'; return; }
  const resp = await apiFetch('/v1/vault/sync', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      vault_path: vaultPath,
      direction: document.getElementById('vaultDirection').value,
      dry_run: document.getElementById('vaultDryRun').checked,
      emit_canvas: document.getElementById('vaultEmitCanvas').checked,
      emit_bases: document.getElementById('vaultEmitBases').checked,
      mirror_typed_edges_as_wikilinks: document.getElementById('vaultMirrorEdges').checked,
      default_privacy_tier: 'local_only',
      preserve_foreign_frontmatter: true,
    }),
  });
  if (!resp.ok) {
    setDom(out, msgSpan('#f87171', 'Sync HTTP ' + resp.status + ': ' + await resp.text()));
    return;
  }
  const r = await resp.json();
  setDom(out, h('div', { class: 'event-item ok' },
    h('strong', null, (r.dry_run ? 'DRY-RUN' : 'SYNCED') + ' (' + r.direction + ')'),
    ' · in=' + r.imported_notes + ' out=' + r.exported_notes + ' upd=' + r.updated_notes + ' skip=' + r.skipped_unchanged,
    h('br'),
    'wikilinks: ' + r.wikilinks_resolved + ' resolved / ' + r.wikilinks_unresolved + ' unresolved · mirrored=' + r.edges_mirrored + ' · redacted=' + r.credentials_redacted,
    r.canvas_written ? [h('br'), 'canvas: ' + r.canvas_written] : null,
    r.bases_written ? ' · bases: ' + r.bases_written : null
  ));
  await loadCortexSnapshot(false);
}

function loadRecallLabTab() {
  refreshBloodStatus();
  loadSerendipity();
}

function bindRecallLabEvents() {
  for (const [id, vid] of [['wVec', 'wVecV'], ['wBm25', 'wBm25V'], ['wPpr', 'wPprV'], ['wQ', 'wQV'], ['wRec', 'wRecV']]) {
    document.getElementById(id).addEventListener('input', (ev) => {
      document.getElementById(vid).textContent = (Number(ev.target.value) / 100).toFixed(2);
    });
  }
  document.getElementById('btnLabRecall').addEventListener('click', runLabRecall);
  document.getElementById('labQueryInput').addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') runLabRecall();
  });
  document.getElementById('btnRefreshBlood').addEventListener('click', refreshBloodStatus);
  document.getElementById('btnSerendipityRefresh').addEventListener('click', loadSerendipity);
  document.getElementById('btnSerendipityDiscover').addEventListener('click', () => discoverSerendipity(false));
  document.getElementById('btnVaultSync').addEventListener('click', runVaultSync);
}

// ===== Existing Overview / Memory Inspector / Tour / Contradictions / Provenance / ROI / Migration / Enterprise =====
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

  const engramRowsEl = document.getElementById('engramRows');
  if (!items.length) {
    setDom(engramRowsEl, h('tr', null, h('td', { colspan: '5', class: 'muted' }, 'No memories match current filter.')));
  } else {
    setDom(engramRowsEl, items.map(e => {
      const src = e.provenance ? e.provenance.source_type + ':' + e.provenance.source_id : 'unknown';
      return h('tr', null,
        h('td', null, tierBadgeEl(e.tier)),
        h('td', null,
          h('div', null,
            String(e.content || '').slice(0, 110) + ' ',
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
          (e.deleted_at || e.quarantined)
            ? h('button', { class: 'sec good', 'data-action': 'restore', 'data-id': e.id }, 'Restore')
            : h('button', { class: 'sec danger', 'data-action': 'soft-delete', 'data-id': e.id }, 'Delete')
        )
      );
    }));
  }
}

async function openInspectorDetail(id) {
  const box = document.getElementById('inspectorDetail');
  box.style.display = 'block';
  setDom(box, h('div', { class: 'muted' }, 'Loading memory inspection detail...'));
  const resp = await apiFetch(`/v1/engrams/${encodeURIComponent(id)}`);
  if (!resp.ok) {
    setDom(box, h('div', { style: 'color:#f87171' }, 'Failed to inspect ' + id + ': HTTP ' + resp.status));
    return;
  }
  const d = await resp.json();
  const s = d.summary;
  const prov = s.provenance || {};
  const sb = d.score_breakdown || {};
  const contribs = (sb.contributions || []).map(c =>
    pillEl('', c.name + ': ' + c.raw_value.toFixed(2) + '×' + c.weight.toFixed(2) + '=' + (c.contribution >= 0 ? '+' : '') + c.contribution.toFixed(2))
  );
  const reinNodes = (d.reinforcement_history || []).length
    ? (d.reinforcement_history || []).slice(-6).reverse().map(r =>
        h('div', { class: 'mono' }, 'reward=' + r.reward.toFixed(2) + ' Q:' + r.q_before.toFixed(2) + '→' + r.q_after.toFixed(2) + ' (' + r.session_id + ')')
      )
    : [h('span', { class: 'muted' }, 'No reinforcement events yet.')];
  const tierNodes = (d.tier_history || []).length
    ? (d.tier_history || []).slice(-6).reverse().map(t =>
        h('div', { class: 'mono' }, t.from_tier + '→' + t.to_tier + ' (' + t.reason + ')')
      )
    : [h('span', { class: 'muted' }, 'No tier transitions recorded yet.')];
  const depNodes = (d.dependencies || []).length
    ? (d.dependencies || []).slice(0, 8).map(dep =>
        h('div', { class: 'mono' }, '[' + dep.direction + ':' + dep.edge_type + '] ' + String(dep.engram_id).slice(0, 8) + ': ' + dep.content_preview)
      )
    : [h('span', { class: 'muted' }, 'No graph dependencies.')];

  const editTa = h('textarea', { id: 'editEngramContent', style: 'min-height:60px;' }, s.content);
  setDom(box,
    h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;' },
      h('strong', null, 'Memory Inspector · ', h('span', { class: 'mono' }, s.id)),
      h('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;' },
        h('button', { class: 'sec', 'data-action': 'pin', 'data-id': s.id }, 'Pin Perm'),
        h('button', { class: 'sec danger', 'data-action': 'quarantine', 'data-id': s.id }, 'Quarantine'),
        h('button', { class: 'sec', 'data-action': 'forget', 'data-id': s.id }, 'Forget'),
        (s.deleted_at || s.quarantined)
          ? h('button', { class: 'sec good', 'data-action': 'restore', 'data-id': s.id }, 'Restore')
          : h('button', { class: 'sec danger', 'data-action': 'soft-delete', 'data-id': s.id }, 'Soft Delete'),
        h('button', { class: 'sec', 'data-action': 'close-detail' }, 'Close')
      )
    ),
    h('div', { style: 'margin-top:8px;' },
      editTa,
      h('div', { class: 'row', style: 'margin-top:6px;' },
        h('input', { id: 'editEngramReason', type: 'text', placeholder: 'Audit reason for correction', value: 'operator_content_correction' }),
        h('button', { class: 'sec', 'data-action': 'save-correction', 'data-id': s.id }, 'Save Correction (Audited)')
      )
    ),
    h('div', { class: 'even-col', style: 'margin-top:8px;' },
      h('div', { class: 'side-box' },
        h('strong', null, 'Provenance & Citation'),
        h('div', { class: 'mono', style: 'margin-top:4px;' }, 'source_id: ' + prov.source_id + ' (' + prov.source_type + ')'),
        h('div', { class: 'mono' }, 'revision: ' + (prov.revision || 'v1') + ' · author: ' + (prov.author_agent || 'unknown')),
        h('div', { class: 'mono' }, 'location: ' + (prov.location || 'none')),
        h('div', { class: 'mono' }, 'sha256: ' + String(prov.content_digest || '').slice(0, 24) + '...'),
        pillEl('warn', prov.verification_status || 'recorded_origin_unverified_truth', 'margin-top:4px;display:inline-block;')
      ),
      h('div', { class: 'side-box' },
        h('strong', null, 'Named Score Breakdown (Confidence Q=' + s.q_value.toFixed(3) + ')'),
        h('div', { class: 'muted', style: 'margin:4px 0;' }, sb.explanation || ''),
        h('div', { style: 'display:flex;flex-wrap:wrap;gap:4px;' }, contribs)
      )
    ),
    h('div', { class: 'even-col', style: 'margin-top:8px;' },
      h('div', { class: 'side-box' },
        h('strong', null, 'Reinforcement & Tier History'),
        reinNodes,
        h('hr', { style: 'border-color:#1e2b45;' }),
        tierNodes
      ),
      h('div', { class: 'side-box' },
        h('strong', null, 'Dependencies (' + (d.dependencies || []).length + ') & Chain (' + (d.provenance_chain || []).length + ')'),
        depNodes
      )
    )
  );
}

async function refreshAll() {
  const [st, abs, gr, eg, conflicts, ibx] = await Promise.all([
    apiFetch('/v1/status').then(r => r.ok ? r.json() : null).catch(() => null),
    apiFetch('/v1/immune/antibodies').then(r => r.ok ? r.json() : []).catch(() => []),
    apiFetch('/v1/graph').then(r => r.ok ? r.json() : { nodes: [], edges: [] }).catch(() => ({ nodes: [], edges: [] })),
    apiFetch('/v1/audit/egress?limit=25').then(r => r.ok ? r.json() : { entries: [], total_bytes_sent: 0, blocked_count: 0 }).catch(() => ({ entries: [], total_bytes_sent: 0, blocked_count: 0 })),
    apiFetch('/v1/contradictions?status=open').then(r => r.ok ? r.json() : []).catch(() => []),
    apiFetch('/v1/inbox?status=pending&limit=1').then(r => r.ok ? r.json() : null).catch(() => null),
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
  if (ibx) {
    const unread = ibx.unread ?? ibx.total ?? 0;
    document.getElementById('statInbox').textContent = String(unread);
    document.getElementById('tabInboxBadge').textContent = String(unread);
  }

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
  if (!entries.length) {
    setDom(egEl, h('div', { class: 'event-item ok' }, 'Zero outbound network payloads recorded.'));
  } else {
    setDom(egEl, entries.map(e => h('div', { class: 'event-item ' + (e.allowed ? 'reconfig' : 'threat') },
      h('strong', null, e.kind),
      ' → ' + e.target_peer + ' [' + String(e.outcome || 'sent').toUpperCase() + ' ' + e.bytes_sent + 'B' + (e.http_status ? ' HTTP ' + e.http_status : '') + ']',
      h('br'),
      'fields=' + ((e.fields_sent || []).join(', ') || 'none') + ' · meta_stripped=' + e.metadata_stripped,
      e.reason ? [h('br'), h('em', null, e.reason)] : null
    )));
  }

  const order = ['perm','long','medium','short','temp','archived'];
  setDom(document.getElementById('tierBadges'), order.map(t =>
    tierBadgeEl(t, t.toUpperCase() + ': ' + (st.tier_counts[t] || 0))
  ));

  const abEl = document.getElementById('antibodyFeed');
  if (!abs.length) {
    setDom(abEl, h('div', { class: 'event-item' }, 'No defensive antibodies recorded yet.'));
  } else {
    setDom(abEl, abs.map(a => h('div', { class: 'event-item threat' },
      h('strong', null, a.threat_category),
      ' [' + a.tlp + ']',
      h('br'),
      'id=' + a.antibody_id + ' attestors=' + (a.attesting_nodes || []).length
    )));
  }

  syncGraph(gr.nodes || [], gr.edges || []);
  await Promise.all([loadInspectorPage(), loadCortexSnapshot(false), refreshBloodStatus()]);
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
  if (activeTab === 'overview') {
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
      if (!mergedContent) return showToast('Enter merged synthesis text first.', true);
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
    setDom(document.getElementById('selectedNode'),
      tierBadgeEl(hit.tier), ' ',
      h('strong', null, 'Q=' + hit.q_value.toFixed(2)),
      ' · ' + hit.label + ' ',
      h('button', { class: 'sec', 'data-action': 'inspect', 'data-id': hit.id }, 'Inspect'), ' ',
      h('button', { class: 'sec', 'data-action': 'hard-switch', 'data-id': hit.id, 'data-target': 'perm', 'data-quarantine': 'false' }, 'Pin Perm'), ' ',
      h('button', { class: 'sec danger', 'data-action': 'hard-switch', 'data-id': hit.id, 'data-target': 'temp', 'data-quarantine': 'true' }, 'Quarantine')
    );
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
  setDom(document.getElementById('recallResults'),
    h('div', null,
      'Auction: ', h('strong', null, String(res.winners.length)),
      ' winners · woken=' + res.woken_local_actors + ' · peers=' + res.peers_queried + ' · ' + res.latency_ms.toFixed(2) + 'ms (' + res.index_strategy + ')'
    ),
    res.federation_blocked_reason
      ? h('div', { style: 'margin-top:6px;padding:6px;background:rgba(245,158,11,0.12);border-radius:6px;color:#fbbf24;' }, res.federation_blocked_reason)
      : null,
    res.winners.map(w => {
      const cit = w.provenance
        ? 'src=' + w.provenance.source_type + ':' + w.provenance.source_id + (w.provenance.location ? ' @ ' + w.provenance.location : '') + ' [' + w.provenance.verification_status + ']'
        : 'src=unknown';
      const why = w.score_breakdown ? w.score_breakdown.explanation : '';
      return h('div', { style: 'margin-top:6px;padding:7px;background:#0d1424;border-radius:6px;' },
        tierBadgeEl(w.tier), ' ',
        h('strong', null, 'bid=' + w.bid_score.toFixed(3)),
        ' (hop=' + w.hop_depth + ', origin=' + w.origin_node + '): ' + w.content,
        h('div', { class: 'muted mono', style: 'font-size:0.69rem;margin-top:3px;' }, cit),
        why ? h('div', { class: 'muted mono', style: 'font-size:0.68rem;' }, why) : null
      );
    })
  );
  refreshAll();
}

async function loadContradictions() {
  const status = document.getElementById('conflictStatusFilter').value;
  const url = status ? `/v1/contradictions?status=${encodeURIComponent(status)}` : '/v1/contradictions';
  const r = await apiFetch(url);
  const el = document.getElementById('conflictList');
  if (!r.ok) {
    setDom(el, h('div', { class: 'muted' }, 'Contradictions unavailable (HTTP ' + r.status + ').'));
    return;
  }
  const list = await r.json();
  if (!list.length) {
    setDom(el, h('div', { class: 'muted' }, 'No contradictions recorded matching filter. Click "Scan Active Memories" to scan.'));
    return;
  }
  setDom(el, list.map(item => {
    const res = item.resolution;
    const a = item.engram_a;
    const b = item.engram_b;
    return h('div', { class: 'conflict-card' },
      h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;' },
        h('div', null,
          pillEl('warn', res.conflict_kind), ' ',
          pillEl(res.status === 'open' ? 'danger' : 'live', res.status), ' ',
          h('span', { class: 'mono muted', style: 'font-size:0.72rem;margin-left:6px;' }, res.id + ' · ' + res.reason)
        ),
        h('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;' },
          a ? h('button', { class: 'sec', 'data-action': 'resolve-conflict', 'data-id': res.id, 'data-conflict-action': 'supersede', 'data-winner': a.id }, 'Supersede → Keep A') : null,
          b ? h('button', { class: 'sec', 'data-action': 'resolve-conflict', 'data-id': res.id, 'data-conflict-action': 'supersede', 'data-winner': b.id }, 'Supersede → Keep B') : null,
          h('button', { class: 'sec', 'data-action': 'resolve-conflict', 'data-id': res.id, 'data-conflict-action': 'retain_both' }, 'Retain Both'),
          h('button', { class: 'sec', 'data-action': 'resolve-conflict', 'data-id': res.id, 'data-conflict-action': 'defer' }, 'Defer'),
          res.status !== 'open' ? h('button', { class: 'sec danger', 'data-action': 'resolve-conflict', 'data-id': res.id, 'data-conflict-action': 'reverse' }, 'Reverse') : null
        )
      ),
      h('div', { class: 'even-col' },
        h('div', { class: 'side-box' },
          h('strong', null, 'Assertion A'), ' ',
          a ? [tierBadgeEl(a.tier), ' Q=' + a.q_value.toFixed(2)] : null,
          h('div', { style: 'margin-top:4px;' }, a ? a.content : '[missing]'),
          h('div', { class: 'muted mono', style: 'font-size:0.69rem;margin-top:4px;' }, 'src=' + (a?.provenance?.source_id || 'unknown'))
        ),
        h('div', { class: 'side-box' },
          h('strong', null, 'Assertion B'), ' ',
          b ? [tierBadgeEl(b.tier), ' Q=' + b.q_value.toFixed(2)] : null,
          h('div', { style: 'margin-top:4px;' }, b ? b.content : '[missing]'),
          h('div', { class: 'muted mono', style: 'font-size:0.69rem;margin-top:4px;' }, 'src=' + (b?.provenance?.source_id || 'unknown'))
        )
      ),
      h('div', { class: 'row', style: 'margin-top:8px;margin-bottom:0;' },
        h('input', { id: 'merge-text-' + res.id, type: 'text', placeholder: 'Optional merged synthesis statement citing both A and B...' }),
        h('button', { class: 'sec good', 'data-action': 'resolve-conflict', 'data-id': res.id, 'data-conflict-action': 'merge' }, 'Merge Synthesis')
      )
    );
  }));
}

async function loadProvenanceTab() {
  const [revs, muts] = await Promise.all([
    apiFetch('/v1/provenance/revocations').then(r => r.ok ? r.json() : []),
    apiFetch('/v1/audit/mutations?limit=30').then(r => r.ok ? r.json() : []),
  ]);
  const revEl = document.getElementById('revokedSourcesList');
  if (!revs.length) {
    setDom(revEl, h('div', { class: 'event-item ok' }, 'No sources have been revoked.'));
  } else {
    setDom(revEl, revs.map(r => h('div', { class: 'event-item threat' },
      h('strong', null, r.source_id),
      ' (by ' + r.actor + ')', h('br'),
      'primary=' + (r.affected_engram_ids || []).length + ' · derived=' + (r.derived_engram_ids || []).length + ' · reason=' + r.reason
    )));
  }
  const mutEl = document.getElementById('mutationAuditFeed');
  if (!muts.length) {
    setDom(mutEl, h('div', { class: 'event-item' }, 'No operator mutations recorded yet.'));
  } else {
    setDom(mutEl, muts.map(m => h('div', { class: 'event-item' },
      h('strong', null, m.action),
      ' on ' + String(m.engram_id).slice(0, 12) + ' by ' + m.actor, h('br'),
      'reason=' + m.reason + (m.after_summary ? ' · ' + m.after_summary : '')
    )));
  }
}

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
  setDom(document.getElementById('roiSummaryGrid'),
    kpiCardEl('Telemetry Records', String(rep.total_telemetry_records || 0)),
    kpiCardEl('Net Cost Reduction', (rep.overall_net_cost_reduction_pct || 0).toFixed(1) + '%', 'color:var(--green)'),
    kpiCardEl('Quality Delta', (rep.overall_quality_delta_pp >= 0 ? '+' : '') + (rep.overall_quality_delta_pp || 0).toFixed(1) + ' pp'),
    kpiCardEl('Net Savings (USD)', '$' + (rep.overall_net_savings_usd || 0).toFixed(4)),
    kpiCardEl('HIVE Operating Cost', '$' + (rep.overall_hive_mind?.hive_operating_cost_usd || 0).toFixed(4)),
    kpiCardEl('Cost / Success Task', '$' + (rep.overall_hive_mind?.cost_per_successful_task_usd || 0).toFixed(4))
  );
  const wfs = rep.workflows || [];
  const roiTbody = document.getElementById('roiWorkflowRows');
  if (!wfs.length) {
    setDom(roiTbody, h('tr', null, h('td', { colspan: '6', class: 'muted' }, 'No matched-task ROI telemetry recorded yet. POST /v1/analytics/roi/record or run hive-bench.')));
  } else {
    setDom(roiTbody, wfs.map(w => h('tr', null,
      h('td', null, h('strong', null, w.workflow)),
      h('td', { class: 'mono' }, '$' + w.no_memory.total_cost_usd.toFixed(4) + ' (' + (w.no_memory.success_rate * 100).toFixed(0) + '%)'),
      h('td', { class: 'mono' }, '$' + w.flat_rag.total_cost_usd.toFixed(4) + ' (' + (w.flat_rag.success_rate * 100).toFixed(0) + '%)'),
      h('td', { class: 'mono' }, '$' + w.hive_mind.total_cost_usd.toFixed(4) + ' (op $' + w.hive_mind.hive_operating_cost_usd.toFixed(4) + ' · ' + (w.hive_mind.success_rate * 100).toFixed(0) + '%)'),
      h('td', { class: 'mono', style: 'color:var(--green)' }, w.net_cost_reduction_vs_no_memory_pct.toFixed(1) + '%'),
      h('td', { class: 'mono' }, (w.quality_delta_vs_no_memory_pp >= 0 ? '+' : '') + w.quality_delta_vs_no_memory_pp.toFixed(1) + ' pp')
    )));
  }
}

async function loadMigrationJobs() {
  const r = await apiFetch('/v1/migrate/jobs');
  const migEl = document.getElementById('migJobsList');
  if (!r.ok) {
    setDom(migEl, h('div', { class: 'event-item' }, 'Migration jobs unavailable (HTTP ' + r.status + ').'));
    return;
  }
  const jobs = await r.json();
  if (!jobs.length) {
    setDom(migEl, h('div', { class: 'event-item' }, 'No migration jobs recorded yet.'));
  } else {
    setDom(migEl, jobs.map(j => h('div', { class: 'event-item ' + (j.status === 'completed' ? 'ok' : j.status === 'rolled_back' ? 'reconfig' : '') },
      h('strong', null, j.job_id),
      ' [' + j.format + ' · ' + j.status + ']', h('br'),
      'imported=' + j.imported_count + ' · dups=' + j.skipped_duplicates + ' · rejected_secrets=' + j.rejected_secrets_or_revoked + ' · privacy_clamped=' + j.privacy_widening_blocked,
      j.status === 'completed' ? [' ', h('button', { class: 'sec danger', 'data-action': 'rollback-migration', 'data-id': j.job_id }, 'Rollback')] : null
    )));
  }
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
    const errText = await resp.text();
    setDom(document.getElementById('backupStatus'), msgSpan('#f87171', 'Policy update failed (' + resp.status + '): ' + errText));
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
    setDom(el, msgSpan('#f87171', '✗ Backup failed (' + resp.status + '): ' + await resp.text()));
    return;
  }
  const rep = await resp.json();
  const v = rep.verification || {};
  if (v.passed && v.signer_identity_anchored && v.undeclared_artifacts_clean) {
    setDom(el, msgSpan('#22c55e', '✓ Verified & anchored snapshot ' + rep.snapshot_name + ' · Ed25519=' + v.signature_valid + ' · Anchored=' + v.signer_identity_anchored + ' · SHA256=' + v.db_sha256_valid + ' · RecallProbe=' + v.recall_probe_ok));
  } else {
    setDom(el, msgSpan('#f87171', '✗ Backup verification FAILED for ' + rep.snapshot_name + ': ' + (v.errors || []).join('; ')));
  }
  refreshAll();
}

function setTourStep(el, cls, title, body, color) {
  el.className = 'tour-step ' + cls;
  setDom(el, h('strong', null, title), h('br'), msgSpan(color, body));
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
    setDom(el, msgSpan('#f87171', 'Revocation failed: ' + await resp.text()));
  } else {
    const rec = await resp.json();
    setDom(el, msgSpan('#22c55e', '✓ Transitively revoked ' + rec.source_id + ' · primary=' + rec.affected_engram_ids.length + ' · derived=' + rec.derived_engram_ids.length));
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
    setDom(el, h('div', { class: 'event-item threat' }, 'Not found: ' + eid));
    return;
  }
  const chain = await resp.json();
  setDom(el, chain.map(n => h('div', { class: 'event-item' },
    h('strong', null, 'depth=' + n.depth),
    ' · ' + String(n.engram_id).slice(0, 12) + ' [' + n.provenance.source_type + ':' + n.provenance.source_id + ']',
    h('br'),
    n.content_preview
  )));
});

document.getElementById('btnRefreshRoi').addEventListener('click', loadRoiTab);
document.getElementById('btnExportRoiJson').addEventListener('click', () => {
  if (!lastRoiJson) return;
  downloadBlob(JSON.stringify(lastRoiJson, null, 2), 'hive-roi-report.json', 'application/json');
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
    setDom(el, msgSpan('#f87171', 'Import failed: ' + await resp.text()));
    return;
  }
  const job = await resp.json();
  setDom(el, msgSpan('#22c55e', '✓ Job ' + job.job_id + ' [' + job.status + ']: imported=' + job.imported_count + ', duplicates=' + job.skipped_duplicates + ', rejected_secrets_or_revoked=' + job.rejected_secrets_or_revoked + ', privacy_clamped=' + job.privacy_widening_blocked + ', lossy=' + (job.lossy_mappings || []).length));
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
    setDom(sel,
      h('option', { value: '' }, 'All Visible Tenants'),
      tenants.map(t => h('option', { value: t.tenant_id, selected: t.tenant_id === cur }, t.tenant_id + ' (' + t.display_name + ')'))
    );
  }
  if (verResp.ok) {
    const v = await verResp.json();
    const b = document.getElementById('entAuditVerifyBadge');
    b.textContent = v.verified ? `VERIFIED (${v.entries_checked} entries, ${v.checkpoints_checked} checkpoints)` : `TAMPER DETECTED (${(v.errors||[]).length})`;
    b.className = v.verified ? 'pill live' : 'pill danger';
  }
  if (audResp.ok) {
    const rows = await audResp.json();
    const audEl = document.getElementById('entAuditList');
    if (!rows.length) {
      setDom(audEl, h('div', { class: 'muted' }, 'No enterprise audit entries recorded yet.'));
    } else {
      setDom(audEl, rows.map(r => h('div', { class: 'event-item' },
        '[#' + r.seq + '] ', h('strong', null, r.action),
        ' (' + r.outcome + ') · ' + r.actor + '/' + r.role + ' · tenant=' + r.tenant_id + ' · hash=' + String(r.entry_hash || '').slice(0, 12) + '...'
      )));
    }
  }
  if (fltResp.ok) {
    const f = await fltResp.json();
    document.getElementById('entFleetBadge').textContent = `${f.total_enrolled} enrolled`;
    setDom(document.getElementById('entFleetSummary'),
      'Compliant: ', h('strong', null, String(f.compliant_nodes)),
      ' · Drifted: ', h('strong', { style: 'color:#f59e0b' }, String(f.drifted_nodes)),
      ' · Offline: ', h('strong', null, String(f.offline_nodes)),
      ' · Revoked: ', h('strong', { style: 'color:#f87171' }, String(f.revoked_nodes)),
      ' · Active Policy: ', h('code', null, f.active_policy_version || 'none')
    );
  }
  if (anaResp.ok) {
    const a = await anaResp.json();
    const cohorts = a.published_cohorts || [];
    setDom(document.getElementById('entAnalyticsBox'),
      'Scope: ', h('code', null, a.tenant_scope),
      ' · Enforced k-floor: ', h('strong', null, 'k ≥ ' + a.k_anonymity_threshold),
      ' · Suppressed (<k): ', h('strong', null, String(a.suppressed_small_cohorts)),
      ' · Excluded revoked/deleted: ', h('strong', null, String(a.excluded_revoked_or_deleted)),
      cohorts.length
        ? h('div', { style: 'margin-top:6px;' }, cohorts.map(c => h('div', { class: 'event-item' },
            h('strong', null, c.cohort_tag),
            ' · contributors=' + c.distinct_contributors + ' · memories=' + c.active_memories + ' · reuse=' + (c.reuse_rate * 100).toFixed(1) + '% · meanQ=' + c.mean_q_value.toFixed(3)
          )))
        : h('div', { class: 'muted', style: 'margin-top:4px;' }, 'No cohorts currently meet k ≥ 5 distinct contributors.')
    );
  }
  if (mktResp.ok) {
    const m = await mktResp.json();
    const installedIds = new Set((m.installed || []).filter(i => i.enabled).map(i => i.id));
    const revokedIds = new Set((m.revocations || []).map(r => r.id));
    setDom(document.getElementById('entMarketplaceList'), (m.catalog || []).map(c => {
      const statePill = revokedIds.has(c.id) ? pillEl('danger', 'revoked')
        : installedIds.has(c.id) ? pillEl('live', 'installed')
        : pillEl('', 'verified ed25519');
      return h('div', { class: 'event-item', style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;' },
        h('div', null,
          h('strong', null, c.name), ' ',
          h('code', null, 'v' + c.version), ' ',
          statePill, h('br'),
          h('span', { class: 'muted' }, c.description + ' · scopes: ' + (c.required_scopes || []).join(', '))
        ),
        (!revokedIds.has(c.id) && !installedIds.has(c.id))
          ? h('button', { class: 'sec', 'data-market-id': c.id }, 'Install')
          : null
      );
    }));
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
  downloadBlob(await r.text(), 'hive-roi-report.csv', 'text/csv;charset=utf-8');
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
  if (!r.ok) { setDom(el, msgSpan('#f87171', await r.text())); return; }
  setDom(el, msgSpan('#22c55e', 'Created tenant ' + tenant_id));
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
    let ev;
    try { ev = JSON.parse(msg.data); } catch { return; }
    const feed = document.getElementById('eventFeed');
    const et = String(ev.event_type || '');
    const cls = et === 'threat_quarantined' ? 'threat' : et === 'reconfigured' ? 'reconfig' : '';
    const el = document.createElement('div');
    el.className = `event-item ${cls}`;
    el.textContent = `[${new Date().toLocaleTimeString()}] ${et}: ${JSON.stringify(ev)}`;
    feed.prepend(el);
    while (feed.children.length > 40) feed.removeChild(feed.lastChild);
    if (et === 'inbox_item_created' || et === 'inbox_item_decided' || et === 'InboxItemCreated' || et === 'InboxItemDecided') {
      if (activeTab === 'inbox') loadInboxTab();
    }
    if (et === 'serendipity_discovered' || et === 'SerendipityDiscovered') {
      if (activeTab === 'recall-lab') loadSerendipity();
    }
    scheduleRefresh();
  };
}

// Boot
bindCortexEvents();
bindSpatialCanvasEvents();
bindBasesEvents();
bindInboxEvents();
bindRecallLabEvents();
resizeCortexCanvas();
refreshAll().then(() => {
  if (cortex.nodes.length) fitCortexView(0);
  loadSerendipity();
});
connectWs();
requestAnimationFrame(stepAndDrawGraph);
