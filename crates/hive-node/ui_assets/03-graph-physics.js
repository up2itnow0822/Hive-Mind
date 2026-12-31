function normalizeLegacyNode(n, i) {
  const trusted = n.tier === 'perm' || n.tier === 'long';
  return {
    id: n.id,
    title: n.label || n.id,
    content_preview: n.label || '',
    tier: n.tier || 'short',
    status: n.quarantined ? 'quarantined' : (trusted ? 'trusted' : 'provisional'),
    q_value: n.q_value ?? 0.5,
    access_count: n.access_count || 0,
    cluster_id: i % 4,
    tags: [],
    pinned: false,
    quarantined: Boolean(n.quarantined),
    privacy_tier: n.privacy_tier || 'local_only',
    created_at: null,
  };
}

function normalizeLegacyEdge(e, idx) {
  return {
    id: e.id || 'edge_' + idx, source: e.source, target: e.target,
    edge_type: e.edge_type || 'associates', weight: e.weight ?? 0.5, pheromone: e.pheromone ?? 0, confirmed: true,
  };
}

async function fetchSnapshotOrLegacy() {
  const resp = await apiFetch('/v1/graph/snapshot?limit=2000&include_quarantined=true&include_layout=true').catch(() => null);
  if (resp && resp.ok) return resp.json();
  const g = await fetchJsonOr('/v1/graph', null);
  if (!g) return null;
  const nodes = (g.nodes || []).map(normalizeLegacyNode);
  const edges = (g.edges || []).map(normalizeLegacyEdge);
  return { engine: 'rust', total_nodes: nodes.length, total_edges: edges.length, nodes, edges, clusters: [] };
}

function initialNodeCoords(n, i, total, old) {
  if (old) return { x: old.x, y: old.y, vx: old.vx, vy: old.vy };
  const angle = (i / Math.max(1, total)) * Math.PI * 2;
  const ring = 90 + (i % 6) * 44;
  const placed = isFiniteNum(n.x) && isFiniteNum(n.y);
  return { x: placed ? n.x : Math.cos(angle) * ring, y: placed ? n.y : Math.sin(angle) * ring, vx: 0, vy: 0 };
}

function hydrateCortexNode(n, i, total, prevById) {
  const old = prevById.get(n.id);
  const pos = initialNodeCoords(n, i, total, old);
  const pinnedOld = old && old.fx !== undefined;
  const fx = pinnedOld ? old.fx : (n.pinned ? pos.x : undefined);
  const fy = pinnedOld ? old.fy : (n.pinned ? pos.y : undefined);
  return { ...n, ...pos, fx, fy, radius: n.radius || 8 };
}

function updateTimeRange(rawNodes) {
  let minTs = Infinity, maxTs = -Infinity;
  for (const n of rawNodes) {
    if (!isFiniteNum(n.created_at)) continue;
    if (n.created_at < minTs) minTs = n.created_at;
    if (n.created_at > maxTs) maxTs = n.created_at;
  }
  if (Number.isFinite(minTs) && Number.isFinite(maxTs) && maxTs > minTs) {
    cortex.timeRange = { min: minTs, max: maxTs };
  }
}

function updateCortexHudCounts(snap) {
  const engine = snap.engine || 'rust';
  cortex.lastLayoutEngine = engine;
  const engPill = byId('cortexEnginePill');
  engPill.textContent = 'engine: ' + engine.toUpperCase();
  engPill.className = engineClass(engine);
  byId('tabGraphBadge').textContent = String(cortex.nodes.length);
  const cCount = cortex.clusters.length || new Set(cortex.nodes.map(n => n.cluster_id ?? 0)).size;
  byId('cortexCountsPill').textContent = cortex.nodes.length + ' nodes · ' + cortex.links.length + ' edges · ' + cCount + ' clusters';
}

function warmupCortexIfNeeded(rawNodes, prevById) {
  const added = cortex.nodes.some(n => !prevById.has(n.id));
  const placed = rawNodes.some(n => isFiniteNum(n.x) && n.x !== 0);
  if ((!added || placed) && cortex.alpha >= 0.05) return;
  cortex.alpha = REDUCED_MOTION ? 0.5 : 0.75;
  if (!REDUCED_MOTION) return;
  for (let t = 0; t < 40; t++) stepCortexPhysics();
  cortex.alpha = 0;
}

async function loadCortexSnapshot(autoFit = false) {
  const snap = await fetchSnapshotOrLegacy();
  if (!snap) return;
  const prevById = cortex.nodeById;
  const rawNodes = snap.nodes || [];
  updateTimeRange(rawNodes);
  cortex.nodes = rawNodes.map((n, i) => hydrateCortexNode(n, i, rawNodes.length, prevById));
  cortex.nodeById = new Map(cortex.nodes.map(n => [n.id, n]));
  cortex.links = (snap.edges || [])
    .map(e => ({ ...e, sourceNode: cortex.nodeById.get(e.source), targetNode: cortex.nodeById.get(e.target) }))
    .filter(e => e.sourceNode && e.targetNode);
  cortex.clusters = snap.clusters || [];
  buildGraphAdjacency();
  seedPhotons();
  updateCortexHudCounts(snap);
  warmupCortexIfNeeded(rawNodes, prevById);
  cortex.needsRedraw = true;
  if (autoFit && cortex.nodes.length) fitCortexView(REDUCED_MOTION ? 0 : 420);
  ensureCortexLoop();
  refreshQuarantinePanel();
}

function applyLinkForces(links, alpha) {
  for (const l of links) {
    const s = l.sourceNode, t = l.targetNode;
    if (!s || !t || s === t) continue;
    let dx = t.x + t.vx - s.x - s.vx;
    let dy = t.y + t.vy - s.y - s.vy;
    const dist = Math.hypot(dx, dy) || 0.001;
    const ds = s.degree || 1;
    const dt = t.degree || 1;
    const bias = ds / (ds + dt);
    const targetDist = cortex.linkDistance + (s.radius + t.radius) * 0.8;
    const k = ((dist - targetDist) / dist) * alpha * (1 / Math.min(ds, dt)) * 0.55;
    dx *= k;
    dy *= k;
    if (t.fx === undefined) { t.vx -= dx * bias; t.vy -= dy * bias; }
    if (s.fx === undefined) { s.vx += dx * (1 - bias); s.vy += dy * (1 - bias); }
  }
}

function integrateNodes(nodes) {
  let sx = 0, sy = 0;
  for (const n of nodes) { sx += n.x; sy += n.y; }
  const cx = sx / nodes.length;
  const cy = sy / nodes.length;
  const friction = 1 - cortex.velocityDecay;
  for (const n of nodes) {
    if (n.fx !== undefined && n.fy !== undefined) {
      n.x = n.fx; n.y = n.fy; n.vx = 0; n.vy = 0;
      continue;
    }
    n.x -= cx * 0.05;
    n.y -= cy * 0.05;
    n.vx *= friction;
    n.vy *= friction;
    n.x += n.vx;
    n.y += n.vy;
  }
}

function resolvePairCollision(a, b) {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const minD = (a.radius || 8) + (b.radius || 8) + 6;
  const d2 = dx * dx + dy * dy;
  if (d2 >= minD * minD || d2 <= 0.0001) return;
  const d = Math.sqrt(d2);
  const push = (minD - d) * 0.35 / d;
  if (a.fx === undefined) { a.x -= dx * push; a.y -= dy * push; }
  if (b.fx === undefined) { b.x += dx * push; b.y += dy * push; }
}

function stepCortexPhysics() {
  const nodes = cortex.nodes;
  if (!nodes.length) return;
  cortex.alpha += (cortex.alphaTarget - cortex.alpha) * cortex.alphaDecay;
  const tree = buildQuadtree(nodes);
  const theta2 = cortex.theta * cortex.theta;
  for (const n of nodes) {
    if (n.fx === undefined || n.fy === undefined) {
      applyBarnesHut(tree, n, cortex.alpha, cortex.chargeStrength, theta2);
    }
  }
  applyLinkForces(cortex.links, cortex.alpha);
  integrateNodes(nodes);
  if (nodes.length > 600) return;
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) resolvePairCollision(nodes[i], nodes[j]);
  }
}

function collectPinnedCoords() {
  const pinned = {};
  for (const n of cortex.nodes) {
    if (n.fx !== undefined && n.fy !== undefined) pinned[n.id] = { x: n.fx, y: n.fy };
  }
  return pinned;
}

function applyLayoutResponse(data) {
  const positions = data.positions || {};
  const from = new Map();
  const to = new Map();
  for (const n of cortex.nodes) {
    const p = positions[n.id];
    if (!p || !isFiniteNum(p.x) || !isFiniteNum(p.y)) continue;
    from.set(n.id, { x: n.x, y: n.y });
    to.set(n.id, { x: p.x, y: p.y, pinned: Boolean(p.pinned) });
  }
  cortex.posTweens = { start: performance.now(), duration: REDUCED_MOTION ? 0 : 620, from, to };
  cortex.alpha = 0;
  const eng = data.engine || 'rust';
  cortex.lastLayoutEngine = eng;
  cortex.lastLayoutMs = data.elapsed_ms || 0;
  const pill = byId('cortexEnginePill');
  pill.textContent = 'engine: ' + eng.toUpperCase() + ' · ' + fmtLatency(data.elapsed_ms);
  pill.className = engineClass(eng);
  byId('cortexLayoutMsg').textContent =
    'Synced ' + data.node_count + ' nodes · ' + data.iterations_run + ' iters · α=' + Number(data.final_alpha || 0).toFixed(4) + ' (' + fmtLatency(data.elapsed_ms) + ')';
  showToast('Layout synced via ' + eng.toUpperCase() + ' (' + fmtLatency(data.elapsed_ms) + ')');
  setTimeout(() => fitCortexView(380), 650);
  cortex.needsRedraw = true;
  ensureCortexLoop();
}

async function syncBloodLayout() {
  const btn = byId('btnSyncBloodLayout');
  const msg = byId('cortexLayoutMsg');
  btn.disabled = true;
  msg.textContent = 'Running Barnes-Hut layout via /v1/graph/layout...';
  try {
    const resp = await postJson('/v1/graph/layout', {
      node_ids: cortex.nodes.map(n => n.id),
      iterations: 120, theta: 0.9, charge_strength: -45.0, link_distance: 68.0,
      link_strength: 0.4, velocity_decay: 0.4, alpha_decay: 0.0228, alpha_min: 0.001,
      center_strength: 0.1, collide_radius_padding: 5.0, seed: 1337,
      pinned: collectPinnedCoords(), prefer_blood: true,
    });
    if (!resp.ok) {
      msg.textContent = 'Layout HTTP ' + resp.status + ' — using client Barnes-Hut fallback.';
      cortex.alpha = 0.85;
      ensureCortexLoop();
      return;
    }
    applyLayoutResponse(await resp.json());
  } finally {
    btn.disabled = false;
  }
}

function screen2Graph(sx, sy) {
  return {
    x: (sx - cortex.width * 0.5 - cortex.cam.x) / cortex.cam.k,
    y: (sy - cortex.height * 0.5 - cortex.cam.y) / cortex.cam.k,
  };
}

function fitCortexView(duration = 400) {
  const vis = cortex.nodes.filter(isNodeVisible);
  if (!vis.length) return;
  const b = computeNodeBounds(vis);
  const dx = Math.max(80, b.maxX - b.minX + 60);
  const dy = Math.max(80, b.maxY - b.minY + 60);
  const pad = 78;
  const k = Math.max(0.18, Math.min(1.42, Math.min((cortex.width - pad * 2) / dx, (cortex.height - pad * 2) / dy)));
  tweenCamera(-((b.minX + b.maxX) * 0.5) * k, -((b.minY + b.maxY) * 0.5) * k, k, duration);
}

function focusCortexNode(node, zoomK = 1.65, duration = 450) {
  if (!node) return;
  const k = Math.min(4.0, Math.max(cortex.cam.k, zoomK));
  tweenCamera(-node.x * k, -node.y * k, k, duration);
}

function tweenCamera(tx, ty, tk, duration) {
  if (duration <= 0) {
    cortex.cam = { x: tx, y: ty, k: tk };
    cortex.camTween = null;
    updateZoomLabel();
    cortex.needsRedraw = true;
    return;
  }
  cortex.camTween = { start: performance.now(), duration, from: { ...cortex.cam }, to: { x: tx, y: ty, k: tk } };
  ensureCortexLoop();
}

function updateZoomLabel() {
  const el = byId('cortexZoomLabel');
  if (el) el.textContent = 'zoom: ' + cortex.cam.k.toFixed(2) + 'x';
}
