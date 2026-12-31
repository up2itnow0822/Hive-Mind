const glState = {
  gl: null,
  available: null,
  nodeProg: null,
  edgeProg: null,
  nodeQuadBuf: null,
  nodeInstBuf: null,
  edgeBuf: null,
  instData: new Float32Array(0),
  edgeData: new Float32Array(0),
  mode: 'auto',
  stressBackup: null,
  stressActive: false,
  fpsFrames: 0,
  fpsStart: 0,
  fpsLast: 0,
  frameMsAvg: 0,
  lastDrawMs: 0,
};

const GL_NODE_VS = [
  '#version 300 es',
  'precision highp float;',
  'layout(location=0) in vec2 aCorner;',
  'layout(location=1) in vec2 aPos;',
  'layout(location=2) in float aRadius;',
  'layout(location=3) in vec4 aColorShape;',
  'uniform vec2 uViewport;',
  'uniform vec3 uCam;',
  'out vec2 vLocal;',
  'out vec3 vColor;',
  'out float vHex;',
  'void main() {',
  '  vec2 screen = aPos * uCam.z + uViewport * 0.5 + uCam.xy;',
  '  float rPx = max(2.2, aRadius * max(0.38, sqrt(uCam.z))) * 1.9;',
  '  vec2 pt = screen + aCorner * rPx;',
  '  vec2 ndc = (pt / uViewport) * 2.0 - 1.0;',
  '  gl_Position = vec4(ndc.x, -ndc.y, 0.0, 1.0);',
  '  vLocal = aCorner * 1.9;',
  '  vColor = aColorShape.rgb;',
  '  vHex = aColorShape.a;',
  '}',
].join('\n');

const GL_NODE_FS = [
  '#version 300 es',
  'precision highp float;',
  'in vec2 vLocal;',
  'in vec3 vColor;',
  'in float vHex;',
  'out vec4 fragColor;',
  'float hexDist(vec2 p) {',
  '  p = abs(p);',
  '  return max(dot(p, normalize(vec2(1.0, 1.73205))), p.x);',
  '}',
  'void main() {',
  '  float d = vHex > 0.5 ? hexDist(vLocal) * 1.08 : length(vLocal);',
  '  if (d > 1.9) discard;',
  '  float halo = exp(-d * 1.9) * 0.42;',
  '  float body = smoothstep(1.02, 0.84, d);',
  '  float rim = smoothstep(0.98, 0.82, d) - smoothstep(0.82, 0.66, d);',
  '  float spec = exp(-length(vLocal - vec2(-0.22, -0.22)) * 3.6) * 0.45 * body;',
  '  vec3 col = vColor * (halo + body * 0.96) + vec3(1.0) * (spec + rim * 0.18);',
  '  float a = clamp(body + halo, 0.0, 1.0);',
  '  fragColor = vec4(col, a);',
  '}',
].join('\n');

const GL_EDGE_VS = [
  '#version 300 es',
  'precision highp float;',
  'layout(location=0) in vec2 aPos;',
  'layout(location=1) in vec4 aColor;',
  'uniform vec2 uViewport;',
  'uniform vec3 uCam;',
  'out vec4 vColor;',
  'void main() {',
  '  vec2 screen = aPos * uCam.z + uViewport * 0.5 + uCam.xy;',
  '  vec2 ndc = (screen / uViewport) * 2.0 - 1.0;',
  '  gl_Position = vec4(ndc.x, -ndc.y, 0.0, 1.0);',
  '  vColor = aColor;',
  '}',
].join('\n');

const GL_EDGE_FS = [
  '#version 300 es',
  'precision highp float;',
  'in vec4 vColor;',
  'out vec4 fragColor;',
  'void main() { fragColor = vColor; }',
].join('\n');

function compileGlShader(gl, type, src) {
  const sh = gl.createShader(type);
  gl.shaderSource(sh, src);
  gl.compileShader(sh);
  if (gl.getShaderParameter(sh, gl.COMPILE_STATUS)) return sh;
  gl.deleteShader(sh);
  return null;
}

function linkGlProgram(gl, vsSrc, fsSrc) {
  const vs = compileGlShader(gl, gl.VERTEX_SHADER, vsSrc);
  const fs = compileGlShader(gl, gl.FRAGMENT_SHADER, fsSrc);
  if (!vs || !fs) return null;
  const prog = gl.createProgram();
  gl.attachShader(prog, vs);
  gl.attachShader(prog, fs);
  gl.linkProgram(prog);
  gl.deleteShader(vs);
  gl.deleteShader(fs);
  if (gl.getProgramParameter(prog, gl.LINK_STATUS)) return prog;
  gl.deleteProgram(prog);
  return null;
}

function hexToRgb01(hex) {
  const v = parseInt(String(hex || '#94a3b8').slice(1), 16);
  return [((v >> 16) & 255) / 255, ((v >> 8) & 255) / 255, (v & 255) / 255];
}

function initWebgl2() {
  if (glState.available !== null) return glState.available;
  const canvas = byId('cortexWebglCanvas');
  if (!canvas) { glState.available = false; return false; }
  const gl = canvas.getContext('webgl2', { antialias: true, alpha: true, preserveDrawingBuffer: true });
  if (!gl) { glState.available = false; return false; }
  const nodeProg = linkGlProgram(gl, GL_NODE_VS, GL_NODE_FS);
  const edgeProg = linkGlProgram(gl, GL_EDGE_VS, GL_EDGE_FS);
  if (!nodeProg || !edgeProg) { glState.available = false; return false; }
  glState.gl = gl;
  glState.nodeProg = nodeProg;
  glState.edgeProg = edgeProg;
  glState.nodeQuadBuf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, glState.nodeQuadBuf);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
  glState.nodeInstBuf = gl.createBuffer();
  glState.edgeBuf = gl.createBuffer();
  gl.enable(gl.BLEND);
  gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
  glState.available = true;
  return true;
}

function shouldUseWebgl2() {
  const want = glState.mode === 'webgl2' || (glState.mode === 'auto' && cortex.nodes.length > 2000);
  if (!want) return false;
  return initWebgl2();
}

function syncRendererVisibility(useGl) {
  const c2d = byId('cortexCanvas');
  const cgl = byId('cortexWebglCanvas');
  if (c2d) c2d.style.display = useGl ? 'none' : 'block';
  if (cgl) cgl.style.display = useGl ? 'block' : 'none';
  const btn = byId('btnToggleRenderer');
  if (btn) btn.textContent = useGl ? 'WebGL2' : 'Canvas2D';
}

function packWebglNodes() {
  const nLen = cortex.nodes.length;
  if (glState.instData.length < nLen * 7) glState.instData = new Float32Array(nLen * 7);
  const buf = glState.instData;
  let count = 0;
  for (let i = 0; i < nLen; i++) {
    const n = cortex.nodes[i];
    if (!isNodeVisible(n)) continue;
    const rgb = hexToRgb01(TIER_COLORS[nodeTier(n)] || '#94a3b8');
    const isHex = (n.tier === 'perm' || n.tier === 'long' || n.quarantined) ? 1.0 : 0.0;
    const off = count * 7;
    buf[off] = n.x;
    buf[off + 1] = n.y;
    buf[off + 2] = n.radius || 7;
    buf[off + 3] = rgb[0];
    buf[off + 4] = rgb[1];
    buf[off + 5] = rgb[2];
    buf[off + 6] = isHex;
    count++;
  }
  return count;
}

function edgeRgba(l) {
  if (l.edge_type === 'contradicts') return [0.97, 0.44, 0.44, 0.42];
  if ((l.pheromone || 0) >= 0.18) return [0.96, 0.62, 0.04, 0.30];
  return [0.28, 0.64, 0.92, cortex.links.length > 5000 ? 0.10 : 0.28];
}

function packWebglEdges() {
  const eLen = cortex.links.length;
  if (glState.edgeData.length < eLen * 12) glState.edgeData = new Float32Array(eLen * 12);
  const buf = glState.edgeData;
  let count = 0;
  for (let i = 0; i < eLen; i++) {
    const l = cortex.links[i];
    const s = l.sourceNode, t = l.targetNode;
    if (!s || !t) continue;
    const c = edgeRgba(l);
    const o = count * 12;
    buf[o] = s.x; buf[o + 1] = s.y; buf[o + 2] = c[0]; buf[o + 3] = c[1]; buf[o + 4] = c[2]; buf[o + 5] = c[3];
    buf[o + 6] = t.x; buf[o + 7] = t.y; buf[o + 8] = c[0]; buf[o + 9] = c[1]; buf[o + 10] = c[2]; buf[o + 11] = c[3];
    count++;
  }
  return count;
}

function drawGlEdges(gl, edgeCount) {
  if (!edgeCount) return;
  const p = glState.edgeProg;
  gl.useProgram(p);
  gl.uniform2f(gl.getUniformLocation(p, 'uViewport'), cortex.width, cortex.height);
  gl.uniform3f(gl.getUniformLocation(p, 'uCam'), cortex.cam.x, cortex.cam.y, cortex.cam.k);
  gl.bindBuffer(gl.ARRAY_BUFFER, glState.edgeBuf);
  gl.bufferData(gl.ARRAY_BUFFER, glState.edgeData.subarray(0, edgeCount * 12), gl.DYNAMIC_DRAW);
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 24, 0);
  gl.vertexAttribDivisor(0, 0);
  gl.enableVertexAttribArray(1);
  gl.vertexAttribPointer(1, 4, gl.FLOAT, false, 24, 8);
  gl.vertexAttribDivisor(1, 0);
  gl.drawArrays(gl.LINES, 0, edgeCount * 2);
}

function drawGlNodes(gl, nodeCount) {
  if (!nodeCount) return;
  const p = glState.nodeProg;
  gl.useProgram(p);
  gl.uniform2f(gl.getUniformLocation(p, 'uViewport'), cortex.width, cortex.height);
  gl.uniform3f(gl.getUniformLocation(p, 'uCam'), cortex.cam.x, cortex.cam.y, cortex.cam.k);
  gl.bindBuffer(gl.ARRAY_BUFFER, glState.nodeQuadBuf);
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 8, 0);
  gl.vertexAttribDivisor(0, 0);
  gl.bindBuffer(gl.ARRAY_BUFFER, glState.nodeInstBuf);
  gl.bufferData(gl.ARRAY_BUFFER, glState.instData.subarray(0, nodeCount * 7), gl.DYNAMIC_DRAW);
  gl.enableVertexAttribArray(1);
  gl.vertexAttribPointer(1, 2, gl.FLOAT, false, 28, 0);
  gl.vertexAttribDivisor(1, 1);
  gl.enableVertexAttribArray(2);
  gl.vertexAttribPointer(2, 1, gl.FLOAT, false, 28, 8);
  gl.vertexAttribDivisor(2, 1);
  gl.enableVertexAttribArray(3);
  gl.vertexAttribPointer(3, 4, gl.FLOAT, false, 28, 12);
  gl.vertexAttribDivisor(3, 1);
  gl.drawArraysInstanced(gl.TRIANGLE_STRIP, 0, 4, nodeCount);
}

function updateRendererBadge(useGl, now, drawMs) {
  const badge = byId('cortexRendererBadge');
  if (!badge) return;
  glState.fpsFrames++;
  glState.frameMsAvg = glState.frameMsAvg ? glState.frameMsAvg * 0.85 + drawMs * 0.15 : drawMs;
  if (!glState.fpsStart) glState.fpsStart = now;
  const dt = now - glState.fpsStart;
  if (dt >= 400) {
    glState.fpsLast = Math.round((glState.fpsFrames * 1000) / dt);
    glState.fpsFrames = 0;
    glState.fpsStart = now;
  }
  const tag = useGl ? 'WebGL2' : 'Canvas2D';
  const fpsTxt = glState.fpsLast ? ' · ' + glState.fpsLast + ' FPS' : '';
  const msTxt = ' (' + glState.frameMsAvg.toFixed(1) + 'ms)';
  badge.textContent = tag + fpsTxt + msTxt;
  badge.className = useGl ? 'pill cyan' : 'pill';
}

function drawCortexWebgl2(now) {
  const t0 = performance.now();
  const gl = glState.gl;
  const canvas = byId('cortexWebglCanvas');
  if (!gl || !canvas) return;
  gl.viewport(0, 0, canvas.width, canvas.height);
  gl.clearColor(0.02, 0.035, 0.075, 1.0);
  gl.clear(gl.COLOR_BUFFER_BIT);
  drawGlEdges(gl, packWebglEdges());
  drawGlNodes(gl, packWebglNodes());
  glState.lastDrawMs = performance.now() - t0;
  updateRendererBadge(true, now, glState.lastDrawMs);
}

function generateSyntheticStressGraph(nodeCount, edgeCount) {
  const tiers = ['perm', 'long', 'medium', 'short', 'temp'];
  const clusters = 12;
  const nodes = [];
  for (let i = 0; i < nodeCount; i++) {
    const cid = i % clusters;
    const ring = cid < 4 ? 0 : 1;
    const ca = (cid / (ring === 0 ? 4 : 8)) * Math.PI * 2 + (ring * 0.32);
    const rx = ring === 0 ? 290 : 760;
    const ry = ring === 0 ? 185 : 430;
    const a = ((i * 2.39996) % (Math.PI * 2));
    const spread = 20 + Math.sqrt((i % 833) + 1) * 5.8;
    const x = Math.cos(ca) * rx + Math.cos(a) * spread;
    const y = Math.sin(ca) * ry + Math.sin(a) * spread;
    const tier = i % 40 === 0 ? 'perm' : tiers[i % tiers.length];
    nodes.push({
      id: 'sim_' + i, title: 'Engram #' + i, content_preview: 'Synthetic stress node',
      tier, status: i % 10 === 0 ? 'trusted' : 'provisional', q_value: 0.3 + ((i * 37) % 70) / 100,
      access_count: (i % 15), cluster_id: cid, quarantined: i % 250 === 0,
      radius: tier === 'perm' ? 6.2 : 2.6 + (i % 3) * 0.8, x, y, vx: 0, vy: 0, degree: 4,
    });
  }
  const links = [];
  for (let e = 0; e < edgeCount; e++) {
    const sIdx = e % nodeCount;
    const sameCluster = e % 6 !== 0;
    const tIdx = sameCluster ? (sIdx + clusters * ((e % 5) + 1)) % nodeCount : (sIdx * 7 + 13) % nodeCount;
    links.push({
      id: 'se_' + e, source: 'sim_' + sIdx, target: 'sim_' + tIdx,
      sourceNode: nodes[sIdx], targetNode: nodes[tIdx],
      edge_type: e % 33 === 0 ? 'contradicts' : 'associates',
      pheromone: e % 9 === 0 ? 0.35 : 0.04, weight: 0.5,
    });
  }
  return { nodes, links };
}

function toggleStress10k() {
  const btn = byId('btnBench10k');
  if (glState.stressActive && glState.stressBackup) {
    cortex.nodes = glState.stressBackup.nodes;
    cortex.links = glState.stressBackup.links;
    cortex.nodeById = glState.stressBackup.nodeById;
    cortex.clusters = glState.stressBackup.clusters;
    glState.stressBackup = null;
    glState.stressActive = false;
    glState.mode = 'auto';
    btn.textContent = '10k Stress';
    byId('cortexCountsPill').textContent = cortex.nodes.length + ' nodes · ' + cortex.links.length + ' edges';
    fitCortexView(0);
    cortex.needsRedraw = true;
    ensureCortexLoop();
    return;
  }
  glState.stressBackup = { nodes: cortex.nodes, links: cortex.links, nodeById: cortex.nodeById, clusters: cortex.clusters };
  const sim = generateSyntheticStressGraph(10000, 20000);
  cortex.nodes = sim.nodes;
  cortex.links = sim.links;
  cortex.nodeById = new Map(sim.nodes.map(n => [n.id, n]));
  cortex.clusters = [];
  cortex.alpha = 0;
  glState.stressActive = true;
  glState.mode = 'webgl2';
  glState.fpsFrames = 0;
  glState.fpsStart = 0;
  btn.textContent = 'Exit 10k';
  byId('cortexCountsPill').textContent = '10,000 nodes · 20,000 edges (WebGL2 stress)';
  byId('tabGraphBadge').textContent = '10k';
  fitCortexView(0);
  cortex.needsRedraw = true;
  ensureCortexLoop();
}

function bindWebglControls() {
  const tBtn = byId('btnToggleRenderer');
  if (tBtn) tBtn.addEventListener('click', () => {
    glState.mode = shouldUseWebgl2() ? 'canvas2d' : 'webgl2';
    if (glState.mode === 'webgl2' && !initWebgl2()) {
      glState.mode = 'canvas2d';
      showToast('WebGL2 unavailable — staying on Canvas2D', true);
    }
    cortex.needsRedraw = true;
    ensureCortexLoop();
  });
  const sBtn = byId('btnBench10k');
  if (sBtn) sBtn.addEventListener('click', toggleStress10k);
  const cgl = byId('cortexWebglCanvas');
  if (!cgl) return;
  cgl.addEventListener('wheel', (ev) => handleCanvasWheel(ev, cgl), { passive: false });
  cgl.addEventListener('pointerdown', (ev) => handleCanvasDown(ev, cgl));
  cgl.addEventListener('pointermove', (ev) => handleCanvasMove(ev, cgl, byId('graphTooltip')));
  cgl.addEventListener('pointerup', () => handleCanvasUp(cgl));
}
