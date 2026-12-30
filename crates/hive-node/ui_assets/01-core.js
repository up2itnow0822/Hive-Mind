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

function setAttr(node, k, v) {
  if (v === null || v === undefined || v === false) return;
  if (k === 'class') node.className = String(v);
  else if (k === 'value') node.value = String(v);
  else if (k === 'selected') node.selected = Boolean(v);
  else if (k === 'disabled') node.disabled = Boolean(v);
  else node.setAttribute(k, v === true ? '' : String(v));
}

function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) setAttr(node, k, v);
  }
  appendChildren(node, children);
  return node;
}

function svgEl(tag, attrs, ...children) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== null && v !== undefined) node.setAttribute(k, String(v));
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

const byId = (id) => document.getElementById(id);
const msgSpan = (color, text) => h('span', { style: 'color:' + color }, text);
const pillEl = (cls, text, style) => h('span', { class: cls ? 'pill ' + cls : 'pill', style: style || null }, text);
const tierBadgeEl = (tier, label) => {
  const t = String(tier || 'temp');
  return h('span', { class: 'tier-badge tier-' + t }, label !== undefined ? label : t);
};
const drawerStatEl = (label, val, valStyle) => h('div', { class: 'drawer-stat' },
  h('div', { class: 'label' }, label),
  h('div', { class: 'val', style: valStyle || null }, val)
);
const kpiCardEl = (label, val, valStyle) => h('div', { class: 'card' },
  h('div', { class: 'stat-label' }, label),
  h('div', { class: 'stat-val', style: valStyle || null }, val)
);
const qbarEl = (q, style) => {
  const pct = Math.round(Math.max(0, Math.min(1, Number(q || 0))) * 100);
  return h('span', { class: 'qbar', style: style || null },
    h('span', { class: 'qfill', style: 'width:' + pct + '%' })
  );
};
const statusClass = (s) => s === 'trusted' ? 'live' : s === 'quarantined' ? 'danger' : 'warn';
const nodeTier = (n) => n.quarantined ? 'quarantined' : (n.tier || 'temp');
const isFiniteNum = (v) => typeof v === 'number' && Number.isFinite(v);
const engineClass = (e) => String(e || '').includes('blood') ? 'pill blood' : 'pill cyan';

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
  '1': '#ef4444', '2': '#f97316', '3': '#eab308',
  '4': '#22c55e', '5': '#06b6d4', '6': '#a855f7',
};

const REDUCED_MOTION = Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);

function fmtLatency(ms) {
  if (!isFiniteNum(ms)) return '-';
  if (ms < 1.0) return Math.round(ms * 1000) + ' µs';
  return ms.toFixed(2) + ' ms';
}

function fmtAgeDays(ts) {
  if (!ts) return '-';
  const sec = typeof ts === 'number' ? ts : Math.floor(Date.parse(ts) / 1000);
  if (!Number.isFinite(sec)) return '-';
  return Math.max(0, Math.round((Date.now() / 1000 - sec) / 86400)) + 'd';
}

function showToast(msg, isError = false) {
  const el = byId('toast');
  if (!el) return;
  el.textContent = msg;
  el.style.borderColor = isError ? 'rgba(248,113,113,0.75)' : 'rgba(245,158,11,0.6)';
  el.classList.add('show');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.remove('show'), 3200);
}

let graphNodes = [];
let graphEdges = [];
let pulseIds = new Set();
let refreshTimer = null;
let lastTourIds = [];
let consentDirty = false;
let inspOffset = 0;
const INSP_LIMIT = 25;
let lastRoiJson = null;
let activeTab = 'cortex';
let serendipityBridges = [];
let inboxCategory = 'all';
let bearerPollTimer = null;

const cortex = {
  nodes: [], links: [], clusters: [], nodeById: new Map(), bridges: [], adj: new Map(),
  alpha: 0, alphaTarget: 0, alphaMin: 0.001, alphaDecay: 0.0228, velocityDecay: 0.4,
  theta: 0.9, chargeStrength: -48, linkDistance: 72,
  cam: { x: 0, y: 0, k: 1 }, camTween: null, posTweens: null,
  hoveredNode: null, selectedNode: null, focusSet: null,
  dragNode: null, dragMoved: false, panning: false, panStart: null,
  tierFilter: 'all', asOfCutoff: null, timeRange: { min: 0, max: 0 },
  showHulls: true, showPhotons: true, showBridges: true, showLabels: true,
  activation: {
    active: false, hits: [], hitIds: new Set(), hop1Ids: new Set(), hop2Ids: new Set(),
    activeEdgeKeys: new Set(), waveStart: 0, engine: '', latencyMs: 0,
  },
  photons: [], needsRedraw: true, rafId: null, width: 960, height: 540, dpr: 1,
  lastLayoutEngine: 'rust', lastLayoutMs: 0,
};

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

async function postJson(url, body) {
  return apiFetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
}

function downloadBlob(text, filename, mime) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: filename });
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const TAB_LOADERS = {
  cortex: () => { resizeCortexCanvas(); cortex.needsRedraw = true; ensureCortexLoop(); },
  canvas: () => loadSpatialCanvas(),
  bases: () => loadBasesExplorer(),
  inbox: () => loadInboxTab(),
  'recall-lab': () => loadRecallLabTab(),
  'self-improve': () => loadSelfImproveTab(),
  'sota-core': () => loadCoreMemoryTab(),
  contradictions: () => loadContradictions(),
  provenance: () => loadProvenanceTab(),
  roi: () => loadRoiTab(),
  migration: () => loadMigrationJobs(),
  enterprise: () => loadEnterpriseTab(),
};

function switchTab(tab) {
  activeTab = tab;
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.getAttribute('data-tab') === tab));
  document.querySelectorAll('.tab-pane').forEach(p => p.classList.toggle('active', p.id === 'pane-' + tab));
  const loader = TAB_LOADERS[tab];
  if (loader) loader();
}
