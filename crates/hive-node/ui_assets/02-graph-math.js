class QuadNode {
  constructor(x0, y0, x1, y1) {
    this.x0 = x0; this.y0 = y0; this.x1 = x1; this.y1 = y1;
    this.cx = 0; this.cy = 0; this.mass = 0;
    this.body = null;
    this.children = null;
  }
}

function computeNodeBounds(nodes) {
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const n of nodes) {
    if (n.x < minX) minX = n.x;
    if (n.y < minY) minY = n.y;
    if (n.x > maxX) maxX = n.x;
    if (n.y > maxY) maxY = n.y;
  }
  return { minX, minY, maxX, maxY };
}

function buildQuadtree(nodes) {
  if (!nodes.length) return null;
  const b = computeNodeBounds(nodes);
  const pad = 16;
  const span = Math.max(b.maxX - b.minX, b.maxY - b.minY, 10) + pad * 2;
  const root = new QuadNode(b.minX - pad, b.minY - pad, b.minX - pad + span, b.minY - pad + span);
  for (const n of nodes) {
    if (isFiniteNum(n.x) && isFiniteNum(n.y)) insertBody(root, n, 0);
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

function reinsertChain(q, head, depth) {
  let cur = head;
  while (cur) {
    const nxt = cur._qnext;
    insertBody(q.children[childIndex(q, cur.x, cur.y)], cur, depth + 1);
    cur = nxt;
  }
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
    const sameSpot = Math.abs(existing.x - body.x) < 1e-4 && Math.abs(existing.y - body.y) < 1e-4;
    if (sameSpot) {
      body._qnext = existing;
      q.body = body;
      return;
    }
    q.body = null;
    subdivide(q);
    reinsertChain(q, existing, depth);
  }
  insertBody(q.children[childIndex(q, body.x, body.y)], body, depth + 1);
}

function leafMass(head) {
  let m = 0, cx = 0, cy = 0, cur = head;
  while (cur) {
    const w = cur.chargeWeight || 1;
    m += w;
    cx += cur.x * w;
    cy += cur.y * w;
    cur = cur._qnext;
  }
  return { m, cx, cy };
}

function accumulateMass(q) {
  if (!q.children) {
    const r = leafMass(q.body);
    q.mass = r.m;
    q.cx = r.m ? r.cx / r.m : 0;
    q.cy = r.m ? r.cy / r.m : 0;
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
  const dist2 = Math.max(1, dx * dx + dy * dy);
  const w = q.x1 - q.x0;
  if (!q.children || (w * w / theta2 < dist2)) {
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
    if (d2 <= r * r && d2 < bestD2) {
      best = n;
      bestD2 = d2;
    }
  }
  return best;
}

function hullChain(pts, cross) {
  const out = [];
  for (const p of pts) {
    while (out.length >= 2 && cross(out[out.length - 2], out[out.length - 1], p) <= 0) out.pop();
    out.push(p);
  }
  out.pop();
  return out;
}

function convexHull(pts) {
  if (pts.length < 3) return pts;
  const s = pts.slice().sort((a, b) => a.x === b.x ? a.y - b.y : a.x - b.x);
  const cross = (o, a, b) => (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x);
  return hullChain(s, cross).concat(hullChain(s.slice().reverse(), cross));
}

function isNodeVisible(n) {
  if (cortex.tierFilter === 'quarantined' && !n.quarantined) return false;
  if (cortex.tierFilter !== 'all' && cortex.tierFilter !== 'quarantined' && n.tier !== cortex.tierFilter) return false;
  if (cortex.asOfCutoff !== null && n.created_at && n.created_at > cortex.asOfCutoff) return false;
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
    const sid = l.source;
    const tid = l.target;
    if (!adj.has(sid) || !adj.has(tid)) continue;
    adj.get(sid).push({ to: tid, edge: l });
    adj.get(tid).push({ to: sid, edge: l });
    deg.set(sid, deg.get(sid) + 1);
    deg.set(tid, deg.get(tid) + 1);
  }
  cortex.adj = adj;
  for (const n of cortex.nodes) {
    n.degree = deg.get(n.id) || 0;
    const rawR = isFiniteNum(n.radius) ? n.radius : 6 + Math.sqrt(n.access_count || 0) * 2;
    n.radius = Math.max(6, Math.min(24, rawR * 0.72 + Math.min(4, n.degree * 0.45)));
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
    if (ph <= 0.08 && i % 3 !== 0) continue;
    cortex.photons.push({
      link: l,
      t: Math.random(),
      speed: 0.0028 + Math.min(0.008, ph * 0.006),
      isWave: false,
      color: ph > 0.25 ? '#fbbf24' : '#22d3ee',
    });
  }
}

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
  return { x: mx + (-dy / len) * len * curvature, y: my + (dx / len) * len * curvature };
}

function quadPoint(s, c, t, u) {
  const inv = 1 - u;
  return {
    x: inv * inv * s.x + 2 * inv * u * c.x + u * u * t.x,
    y: inv * inv * s.y + 2 * inv * u * c.y + u * u * t.y,
  };
}
