function groupVisibleClusters() {
  const groups = new Map();
  for (const n of cortex.nodes) {
    if (!isNodeVisible(n)) continue;
    const cid = n.cluster_id ?? 0;
    if (!groups.has(cid)) groups.set(cid, []);
    groups.get(cid).push(n);
  }
  return groups;
}

function buildPaddedHull(list) {
  let cx = 0, cy = 0;
  for (const n of list) { cx += n.x; cy += n.y; }
  cx /= list.length;
  cy /= list.length;
  const pts = [];
  for (const n of list) {
    const dx = n.x - cx;
    const dy = n.y - cy;
    const len = Math.hypot(dx, dy) || 1;
    const p = (n.radius || 8) + 28;
    pts.push({ x: n.x + (dx / len) * p, y: n.y + (dy / len) * p });
    if (list.length === 2) {
      pts.push({ x: n.x - (dy / len) * p, y: n.y + (dx / len) * p });
      pts.push({ x: n.x + (dy / len) * p, y: n.y - (dx / len) * p });
    }
  }
  return { cx, hull: convexHull(pts) };
}

function drawRoundedHullPath(ctx, hull) {
  const last = hull[hull.length - 1];
  ctx.beginPath();
  ctx.moveTo((last.x + hull[0].x) * 0.5, (last.y + hull[0].y) * 0.5);
  for (let i = 0; i < hull.length; i++) {
    const p0 = hull[i];
    const p1 = hull[(i + 1) % hull.length];
    ctx.quadraticCurveTo(p0.x, p0.y, (p0.x + p1.x) * 0.5, (p0.y + p1.y) * 0.5);
  }
  ctx.closePath();
}

function drawClusterHulls(ctx, k) {
  const labelMap = new Map((cortex.clusters || []).map(c => [c.cluster_id, c.label]));
  for (const [cid, list] of groupVisibleClusters()) {
    if (list.length < 2) continue;
    const { cx, hull } = buildPaddedHull(list);
    if (hull.length < 3) continue;
    const color = CLUSTER_PALETTE[Math.abs(cid) % CLUSTER_PALETTE.length];
    ctx.save();
    drawRoundedHullPath(ctx, hull);
    ctx.fillStyle = color + '10';
    ctx.strokeStyle = color + '36';
    ctx.lineWidth = Math.max(0.8, 1.2 / k);
    ctx.fill();
    ctx.stroke();
    let topY = hull[0].y;
    for (const p of hull) if (p.y < topY) topY = p.y;
    const fs = Math.max(8, Math.min(13, 11 / Math.max(0.55, k)));
    ctx.font = '700 ' + fs + 'px ui-monospace, monospace';
    ctx.fillStyle = color + 'aa';
    ctx.textAlign = 'center';
    ctx.fillText(String(labelMap.get(cid) || 'cluster ' + cid).toUpperCase(), cx, topY - 6 / k);
    ctx.restore();
  }
}

function classifyLinks() {
  const wave = cortex.activation;
  const b = { normal: [], pheromone: [], contradict: [], activeWave: [] };
  for (const l of cortex.links) {
    if (!isNodeVisible(l.sourceNode) || !isNodeVisible(l.targetNode)) continue;
    const k1 = l.source + '|' + l.target;
    const k2 = l.target + '|' + l.source;
    if (wave.active && (wave.activeEdgeKeys.has(k1) || wave.activeEdgeKeys.has(k2))) b.activeWave.push(l);
    else if (l.edge_type === 'contradicts') b.contradict.push(l);
    else if ((l.pheromone || 0) >= 0.18) b.pheromone.push(l);
    else b.normal.push(l);
  }
  return b;
}

function traceArrowheads(ctx, list, color, k) {
  if (k < 0.65) return;
  ctx.setLineDash([]);
  ctx.fillStyle = color;
  const aLen = 6 / Math.max(0.6, k);
  for (const l of list) {
    const s = l.sourceNode, t = l.targetNode;
    if (s === t) continue;
    const c = bezierControlPoint(s, t, 0.14);
    const p = quadPoint(s, c, t, 0.56);
    const prev = quadPoint(s, c, t, 0.50);
    const ang = Math.atan2(p.y - prev.y, p.x - prev.x);
    ctx.beginPath();
    ctx.moveTo(p.x, p.y);
    ctx.lineTo(p.x - Math.cos(ang - 0.42) * aLen, p.y - Math.sin(ang - 0.42) * aLen);
    ctx.lineTo(p.x - Math.cos(ang + 0.42) * aLen, p.y - Math.sin(ang + 0.42) * aLen);
    ctx.closePath();
    ctx.fill();
  }
}

function strokeLinkBatch(ctx, list, opts, k) {
  if (!list.length) return;
  ctx.save();
  ctx.beginPath();
  ctx.strokeStyle = opts.color;
  ctx.lineWidth = opts.width / Math.max(0.5, k);
  if (opts.dash) ctx.setLineDash(opts.dash.map(v => v / Math.max(0.5, k)));
  for (const l of list) {
    const s = l.sourceNode, t = l.targetNode;
    if (s === t) {
      ctx.moveTo(s.x, s.y);
      ctx.bezierCurveTo(s.x - 26, s.y - 26, s.x + 26, s.y - 26, s.x, s.y);
    } else {
      const c = bezierControlPoint(s, t, 0.14);
      ctx.moveTo(s.x, s.y);
      ctx.quadraticCurveTo(c.x, c.y, t.x, t.y);
    }
  }
  ctx.stroke();
  if (opts.arrows) traceArrowheads(ctx, list, opts.color, k);
  ctx.restore();
}

function drawBridgeArcs(ctx, now, k) {
  if (!cortex.showBridges || !cortex.bridges.length) return;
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
      const pt = quadPoint(a, c, b, (now * 0.00045 + (br.score || 0)) % 1);
      ctx.setLineDash([]);
      ctx.fillStyle = '#fde68a';
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, 3.2 / Math.max(0.6, k), 0, Math.PI * 2);
      ctx.fill();
    }
  }
  ctx.restore();
}

function drawPhotons(ctx, k) {
  if (!cortex.showPhotons || REDUCED_MOTION) return;
  ctx.save();
  for (const ph of cortex.photons) {
    const l = ph.link;
    if (!l || l.sourceNode === l.targetNode) continue;
    if (!isNodeVisible(l.sourceNode) || !isNodeVisible(l.targetNode)) continue;
    const pt = quadPoint(l.sourceNode, bezierControlPoint(l.sourceNode, l.targetNode, 0.14), l.targetNode, ph.t);
    ctx.beginPath();
    ctx.arc(pt.x, pt.y, (ph.isWave ? 3.5 : 2.1) / Math.max(0.6, k), 0, Math.PI * 2);
    ctx.fillStyle = ph.color;
    ctx.shadowColor = ph.color;
    ctx.shadowBlur = ph.isWave ? 10 : 5;
    ctx.fill();
  }
  ctx.restore();
}

function nodeGlowStrength(n, flags) {
  if (flags.isHit) return 1.0;
  if (flags.isHop1) return 0.65;
  if (flags.isSelected) return 0.9;
  return (n.q_value || 0.5) * 0.45;
}

function drawNodeRings(ctx, n, flags, now, k, pulsePhase) {
  const r = n.radius || 8, glow = nodeGlowStrength(n, flags);
  if (glow > 0.2) {
    const hr = r * (flags.isHit ? 2.8 : 2.1);
    const hg = ctx.createRadialGradient(n.x, n.y, r * 0.3, n.x, n.y, hr);
    const hc = flags.isHit ? '#22d3ee' : (flags.isHop1 ? '#fbbf24' : flags.baseColor);
    hg.addColorStop(0, hc + '55'); hg.addColorStop(1, hc + '00');
    ctx.fillStyle = hg; ctx.beginPath(); ctx.arc(n.x, n.y, hr, 0, Math.PI * 2); ctx.fill();
  }
  if (flags.isHit && !REDUCED_MOTION) {
    const el = ((now - cortex.activation.waveStart) * 0.0011) % 1.4;
    ctx.beginPath(); ctx.arc(n.x, n.y, r + el * 30, 0, Math.PI * 2);
    ctx.strokeStyle = 'rgba(34,211,238,' + Math.max(0, 1 - el / 1.4) * 0.85 + ')';
    ctx.lineWidth = 1.8 / Math.max(0.6, k); ctx.stroke();
  }
  if (n.quarantined && !REDUCED_MOTION) {
    ctx.beginPath(); ctx.arc(n.x, n.y, r + 4 + Math.sin(pulsePhase * 1.4) * 2.5, 0, Math.PI * 2);
    ctx.strokeStyle = 'rgba(248,113,113,0.65)'; ctx.lineWidth = 1.2 / Math.max(0.6, k); ctx.stroke();
  }
}

function drawPinBadge(ctx, n, k) {
  const r = n.radius || 8;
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

function nodeFlags(n) {
  const w = cortex.activation;
  const isSelected = Boolean(cortex.selectedNode && cortex.selectedNode.id === n.id);
  const isHovered = Boolean(cortex.hoveredNode && cortex.hoveredNode.id === n.id);
  return {
    isHit: w.active && w.hitIds.has(n.id), isHop1: w.active && w.hop1Ids.has(n.id), isHop2: w.active && w.hop2Ids.has(n.id),
    isSelected, isHovered, baseColor: TIER_COLORS[nodeTier(n)] || '#94a3b8',
  };
}

function drawNodeShape(ctx, n, f, r, k) {
  const isHex = n.tier === 'perm' || n.tier === 'long' || Boolean(n.quarantined);
  if (isHex) drawHexagon(ctx, n.x, n.y, r + 1.2);
  else { ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2); }
  const emph = f.isSelected || f.isHit;
  ctx.fillStyle = f.baseColor; ctx.fill();
  ctx.strokeStyle = emph ? '#ffffff' : (f.isHovered ? '#fde68a' : '#060a14');
  ctx.lineWidth = (emph ? 2.4 : 1.4) / Math.max(0.6, k); ctx.stroke();
}

function drawCortexNode(ctx, n, now, k, pulsePhase) {
  const f = nodeFlags(n), r = n.radius || 8;
  const dimWave = cortex.activation.active && !f.isHit && !f.isHop1 && !f.isHop2;
  const dimFocus = cortex.focusSet && !cortex.focusSet.has(n.id);
  ctx.save(); ctx.globalAlpha = dimWave ? 0.22 : (dimFocus ? 0.2 : 1.0);
  drawNodeRings(ctx, n, f, now, k, pulsePhase); drawNodeShape(ctx, n, f, r, k);
  ctx.beginPath(); ctx.arc(n.x - r * 0.2, n.y - r * 0.2, r * 0.34, 0, Math.PI * 2);
  ctx.fillStyle = 'rgba(255,255,255,0.42)'; ctx.fill();
  if (n.fx !== undefined && n.fy !== undefined) drawPinBadge(ctx, n, k);
  ctx.restore();
}

function labelPriority(n, f, k) {
  if (f.isSelected) return 4;
  if (f.isHovered) return 3;
  if (f.isHit) return 2;
  const isHub = (n.degree || 0) >= 4 || n.tier === 'perm';
  if (k >= 0.58 && isHub) return 1;
  return k >= 1.05 ? 0 : -1;
}

function collectLabelCandidates(k) {
  const out = [];
  for (const n of cortex.nodes) {
    if (!isNodeVisible(n)) continue;
    const f = nodeFlags(n), prio = labelPriority(n, f, k);
    if (prio >= 0) out.push({ n, isHit: f.isHit, isSelected: f.isSelected, prio });
  }
  return out.sort((a, b) => b.prio - a.prio || (b.n.q_value || 0) - (a.n.q_value || 0));
}

function boxOverlaps(a, b, m) {
  if (a.x >= b.x + b.w + m || a.x + a.w + m <= b.x) return false;
  return !(a.y >= b.y + b.h + m || a.y + a.h + m <= b.y);
}

function paintLabelPill(ctx, item, box, lx, raw, scale) {
  const stroke = item.isHit ? 'rgba(34,211,238,0.85)' : (item.isSelected ? 'rgba(245,158,11,0.85)' : 'rgba(148,163,184,0.28)');
  ctx.save(); ctx.fillStyle = (item.isHit || item.isSelected) ? 'rgba(6,15,28,0.94)' : 'rgba(6,10,19,0.82)';
  ctx.strokeStyle = stroke; ctx.lineWidth = 1 / scale; ctx.beginPath();
  if (ctx.roundRect) ctx.roundRect(box.x, box.y, box.w, box.h, 4 / scale); else ctx.rect(box.x, box.y, box.w, box.h);
  ctx.fill(); ctx.stroke(); ctx.fillStyle = item.isHit ? '#a5f3fc' : '#e6edf7'; ctx.fillText(raw, lx, item.n.y); ctx.restore();
}

function drawLodLabels(ctx, k) {
  if (!cortex.showLabels) return;
  const fs = Math.max(8, Math.min(13, 11.5 / Math.max(0.65, Math.sqrt(k))));
  const scale = Math.max(0.6, k), padX = 5 / scale, pillH = fs + 6 / scale, margin = 3 / scale, drawn = [];
  ctx.font = '600 ' + fs + 'px ui-sans-serif, system-ui, sans-serif';
  ctx.textBaseline = 'middle'; ctx.textAlign = 'left';
  for (const item of collectLabelCandidates(k)) {
    const raw = String(item.n.title || item.n.id).slice(0, item.prio >= 3 ? 36 : 22);
    const lx = item.n.x + (item.n.radius || 8) + 6 / scale;
    const box = { x: lx - padX, y: item.n.y - pillH * 0.5, w: ctx.measureText(raw).width + padX * 2, h: pillH };
    if (item.prio < 3 && drawn.some(b => boxOverlaps(box, b, margin))) continue;
    drawn.push(box); paintLabelPill(ctx, item, box, lx, raw, scale);
  }
}

function drawEmptyGraphState(ctx, w, h) {
  ctx.save();
  drawHexagon(ctx, w * 0.5, h * 0.46, 38);
  ctx.strokeStyle = 'rgba(245,158,11,0.32)';
  ctx.lineWidth = 1.6;
  ctx.stroke();
  drawHexagon(ctx, w * 0.5, h * 0.46, 22);
  ctx.strokeStyle = 'rgba(34,211,238,0.28)';
  ctx.lineWidth = 1.1;
  ctx.stroke();
  ctx.fillStyle = 'rgba(142,160,188,0.85)';
  ctx.font = '600 13px ui-sans-serif, system-ui, sans-serif';
  ctx.textAlign = 'center';
  ctx.fillText('No engrams loaded yet — ingest memories or sync a vault to illuminate the Hive Cortex.', w * 0.5, h * 0.46 + 62);
  ctx.restore();
}

function drawCortexFrame(now) {
  const useGl = shouldUseWebgl2();
  syncRendererVisibility(useGl);
  if (useGl) { drawCortexWebgl2(now); return; }
  const t0 = performance.now();
  const canvas = byId('cortexCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const w = cortex.width, h = cortex.height, k = cortex.cam.k;
  ctx.setTransform(cortex.dpr, 0, 0, cortex.dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const vg = ctx.createRadialGradient(w * 0.5, h * 0.45, 20, w * 0.5, h * 0.45, Math.max(w, h) * 0.65);
  vg.addColorStop(0, 'rgba(20,40,74,0.25)');
  vg.addColorStop(1, 'rgba(2,5,11,0)');
  ctx.fillStyle = vg;
  ctx.fillRect(0, 0, w, h);
  if (!cortex.nodes.length) { drawEmptyGraphState(ctx, w, h); return; }

  ctx.translate(w * 0.5 + cortex.cam.x, h * 0.5 + cortex.cam.y);
  ctx.scale(k, k);
  if (cortex.showHulls) drawClusterHulls(ctx, k);
  const b = classifyLinks();
  const dim = cortex.activation.active || Boolean(cortex.focusSet);
  strokeLinkBatch(ctx, b.normal, { color: dim ? 'rgba(100,126,165,0.12)' : 'rgba(100,140,190,0.28)', width: 1.0 }, k);
  strokeLinkBatch(ctx, b.pheromone, { color: cortex.activation.active ? 'rgba(245,158,11,0.22)' : 'rgba(245,158,11,0.62)', width: 1.6, arrows: true }, k);
  strokeLinkBatch(ctx, b.contradict, { color: 'rgba(248,113,113,0.68)', width: 1.5, dash: [5, 4], arrows: true }, k);
  strokeLinkBatch(ctx, b.activeWave, { color: 'rgba(34,211,238,0.92)', width: 2.4, arrows: true }, k);
  drawBridgeArcs(ctx, now, k);
  drawPhotons(ctx, k);
  const phase = (now * 0.003) % (Math.PI * 2);
  for (const n of cortex.nodes) if (isNodeVisible(n)) drawCortexNode(ctx, n, now, k, phase);
  drawLodLabels(ctx, k);
  updateRendererBadge(false, now, performance.now() - t0);
}

function advanceCamTween(now) {
  const tw = cortex.camTween;
  if (!tw) return false;
  const t = Math.min(1, (now - tw.start) / Math.max(1, tw.duration));
  const e = 1 - (1 - t) * (1 - t);
  cortex.cam.x = tw.from.x + (tw.to.x - tw.from.x) * e;
  cortex.cam.y = tw.from.y + (tw.to.y - tw.from.y) * e;
  cortex.cam.k = tw.from.k + (tw.to.k - tw.from.k) * e;
  updateZoomLabel();
  if (t >= 1) cortex.camTween = null;
  return true;
}

function advancePosTweens(now) {
  const tw = cortex.posTweens;
  if (!tw) return false;
  const t = tw.duration <= 0 ? 1 : Math.min(1, (now - tw.start) / tw.duration);
  const e = 1 - Math.pow(1 - t, 3);
  for (const n of cortex.nodes) {
    const f = tw.from.get(n.id), to = tw.to.get(n.id);
    if (!f || !to) continue;
    n.x = f.x + (to.x - f.x) * e;
    n.y = f.y + (to.y - f.y) * e;
    if (to.pinned) { n.fx = to.x; n.fy = to.y; }
  }
  if (t >= 1) cortex.posTweens = null;
  return true;
}

function hasAmbientMotion() {
  if (REDUCED_MOTION) return false;
  if (cortex.activation.active) return true;
  if (cortex.bridges.length && cortex.showBridges) return true;
  return cortex.nodes.some(n => n.quarantined);
}

function advancePhotons() {
  if (!cortex.showPhotons || REDUCED_MOTION || !cortex.photons.length) return false;
  for (const ph of cortex.photons) ph.t = (ph.t + ph.speed) % 1;
  return true;
}

function cortexTick(now) {
  cortex.rafId = null;
  if (activeTab !== 'cortex') return;
  let active = advanceCamTween(now);
  active = advancePosTweens(now) || active;
  if (cortex.alpha > cortex.alphaMin || cortex.alphaTarget > 0) { stepCortexPhysics(); active = true; }
  active = advancePhotons() || active;
  active = hasAmbientMotion() || active;
  if (active || cortex.needsRedraw) { drawCortexFrame(now); cortex.needsRedraw = false; }
  if (active) cortex.rafId = requestAnimationFrame(cortexTick);
}

function ensureCortexLoop() {
  if (!cortex.rafId && activeTab === 'cortex') cortex.rafId = requestAnimationFrame(cortexTick);
}

function resizeCortexCanvas() {
  const wrap = byId('cortexStageWrap'), canvas = byId('cortexCanvas');
  if (!wrap || !canvas) return;
  const rect = wrap.getBoundingClientRect();
  if (rect.width < 10 || rect.height < 10) return;
  cortex.width = rect.width;
  cortex.height = rect.height;
  cortex.dpr = Math.min(window.devicePixelRatio || 1, 2);
  const pw = Math.round(rect.width * cortex.dpr), ph = Math.round(rect.height * cortex.dpr);
  canvas.width = pw; canvas.height = ph;
  const glc = byId('cortexWebglCanvas');
  if (glc) { glc.width = pw; glc.height = ph; }
  cortex.needsRedraw = true;
  ensureCortexLoop();
}
