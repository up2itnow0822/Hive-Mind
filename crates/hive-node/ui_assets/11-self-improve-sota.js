const coreMemState = { blocks: [], selectedBlock: 'operating_rules' };
let lastPsiPhases = [];

const DEFAULT_PSI_PHASES = [
  { phase: 'guided_exploration', status: 'ready', summary: 'Scan active corpus & telemetry for candidate improvements.' },
  { phase: 'out_of_basin_utility', status: 'ready', summary: 'Check cross-cluster serendipity bridges for non-obvious wins.' },
  { phase: 'compositional_synthesis', status: 'ready', summary: 'Combine validated capabilities into reusable workflows.' },
  { phase: 'quality_gated_adoption', status: 'ready', summary: 'Archive prior wording non-destructively; sandbox/draft PR only.' },
];

function buildPsiPhaseCard(p, idx) {
  const done = p.status === 'completed' || p.status === 'evaluated';
  const metrics = p.candidates_found !== undefined
    ? h('div', { class: 'mono small', style: 'margin-top:4px;color:#fcd34d;' },
        'cands=' + p.candidates_found + ' · q=' + Number(p.quality_score || 0).toFixed(2) + ' · archived=' + (p.archived_count || 0))
    : null;
  return h('div', { class: 'psi-phase-card' },
    h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:4px;' },
      h('strong', null, (idx + 1) + '. ' + p.phase), pillEl(done ? 'live' : 'cyan', p.status || 'ready')),
    h('div', { class: 'small muted' }, p.summary || 'Pending cycle'), metrics);
}

function renderPsiPhases(phases) {
  const box = byId('psiPhasesList');
  if (!box) return;
  const rows = (phases && phases.length) ? phases : (lastPsiPhases.length ? lastPsiPhases : DEFAULT_PSI_PHASES);
  setDom(box, rows.map(buildPsiPhaseCard));
}

function renderReuseEscalations(items) {
  const el = byId('psiReuseList');
  if (!el) return;
  if (!items || !items.length) {
    setDom(el, h('div', { class: 'muted small' }, 'No 3× recurring task patterns yet. Pass observed_tasks in a PSI cycle to test escalation.'));
    return;
  }
  setDom(el, items.map(r => h('div', { class: 'event-item ok' },
    h('div', { style: 'display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-bottom:3px;' },
      h('strong', null, r.key), pillEl('warn', r.count + '×'), pillEl('cyan', r.stage || 'tracked')),
    h('div', { class: 'small muted' }, r.recommendation || '')
  )));
}

function renderGoGates(gates) {
  const el = byId('psiGoGates');
  if (!el) return;
  const list = gates && gates.length ? gates : ['weight_rewrite', 'aide_squared', 'live_production', 'wallet', 'credentials'];
  setDom(el, list.map(g => pillEl('danger', 'BLOCK: ' + g)));
}

function renderArchiveRow(a) {
  const restored = Boolean(a.restored_at);
  const btn = restored
    ? pillEl('live', 'restored')
    : h('button', { class: 'sec good', 'data-restore-id': a.id }, 'Restore');
  return h('div', { class: 'inbox-card', style: 'padding:9px 11px;' },
    h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:4px;' },
      h('div', null, pillEl('purple', a.target_kind || 'snapshot'), ' ', h('strong', null, a.target_key || a.id)),
      btn
    ),
    h('div', { class: 'mono small muted' }, 'id=' + String(a.id).slice(0, 14) + ' · cycle=' + String(a.cycle_id || '-').slice(0, 12) + ' · sha=' + String(a.content_sha256 || '').slice(0, 10)),
    h('div', { class: 'small muted', style: 'margin-top:3px;' }, a.reason || 'quality_gated_adoption undo snapshot')
  );
}

async function loadSelfImproveArchive() {
  const el = byId('psiArchiveList');
  if (!el) return;
  const data = await fetchJsonOr('/v1/self-improve/archive', null);
  const items = data ? (data.archives || data.items || []) : [];
  byId('psiArchiveCount').textContent = String(items.length);
  if (!items.length) {
    setDom(el, h('div', { class: 'muted small' }, 'No undo-archive snapshots recorded yet. Run a PSI cycle to create one.'));
    return;
  }
  setDom(el, items.map(renderArchiveRow));
  el.querySelectorAll('[data-restore-id]').forEach(btn => btn.addEventListener('click', () => restoreArchiveEntry(btn.getAttribute('data-restore-id'))));
}

async function restoreArchiveEntry(id) {
  const resp = await postJson('/v1/self-improve/restore/' + encodeURIComponent(id), {});
  const out = byId('psiCycleResult');
  if (!resp.ok) {
    setDom(out, msgSpan('#f87171', 'Restore failed (' + resp.status + '): ' + await resp.text()));
    return;
  }
  const r = await resp.json();
  setDom(out, msgSpan('#22c55e', '✓ Restored undo archive ' + String(r.id).slice(0, 14) + ' (' + r.target_key + ')'));
  showToast('Archive restored: ' + r.target_key);
  await loadSelfImproveTab();
}

function applySelfImproveStatus(st) {
  byId('psiModeBadge').textContent = 'mode: ' + (st.mode || 'psi_first_rsi_l1_l2');
  byId('psiCyclesStat').textContent = String(st.cycles_total ?? 0);
  byId('psiMaxLevelStat').textContent = 'L' + (st.rsi_max_level ?? 2);
  byId('psiPendingStat').textContent = String(st.pending_proposals ?? 0);
  byId('psiArchiveStat').textContent = String(st.undo_archive_count ?? 0);
  renderGoGates(st.go_required_gates);
  renderReuseEscalations(st.reuse_candidates);
  renderPsiPhases(st.last_cycle ? (st.last_cycle.psi_phases || []) : []);
}

async function loadSelfImproveTab() {
  const st = await fetchJsonOr('/v1/self-improve/status', null);
  if (!st) { byId('psiModeBadge').textContent = 'self-improve: unavailable'; return; }
  applySelfImproveStatus(st);
  await loadSelfImproveArchive();
}

function buildDefaultCyclePayload() {
  const raw = byId('psiObservedTasks').value.trim();
  const tasks = raw ? raw.split(',').map(s => s.trim()).filter(Boolean) : [];
  return {
    run_psi: true, run_rsi: true, rsi_level: Number(byId('psiRsiLevel').value) || 1,
    sandbox: true, observed_tasks: tasks, note: byId('psiCycleNote').value.trim() || 'ui_sandbox_psi_cycle',
  };
}

function safeJsonParse(txt) {
  try { return JSON.parse(txt); } catch { return null; }
}

async function runSelfImproveCycle(override) {
  const body = override || buildDefaultCyclePayload();
  const resp = await postJson('/v1/self-improve/cycle', body);
  const out = byId('psiCycleResult'), txt = await resp.text(), parsed = safeJsonParse(txt);
  if (!resp.ok) {
    const reason = parsed?.blocked_reason || txt;
    setDom(out, msgSpan('#fbbf24', 'FAIL-CLOSED HTTP ' + resp.status + ': ' + reason));
    return;
  }
  if (parsed?.psi_phases && parsed.psi_phases.length) {
    lastPsiPhases = parsed.psi_phases;
    renderPsiPhases(parsed.psi_phases);
  }
  if (parsed?.rsi_review?.reuse_escalations) renderReuseEscalations(parsed.rsi_review.reuse_escalations);
  setDom(out, msgSpan('#22c55e', '✓ Cycle complete · sandbox=' + String(body.sandbox !== false) + ' · L' + (body.rsi_level || 1)));
  showToast('PSI-first cycle completed');
  await loadSelfImproveTab();
}

function renderCoreMemoryCards() {
  const el = byId('coreMemoryList');
  if (!el) return;
  if (!coreMemState.blocks.length) {
    setDom(el, h('div', { class: 'muted small' }, 'No core memory blocks returned.'));
    return;
  }
  setDom(el, coreMemState.blocks.map(b => {
    const isSel = b.block === coreMemState.selectedBlock;
    return h('button', { class: 'sec' + (isSel ? ' active-toggle' : ''), 'data-core-block': b.block },
      b.block + ' (v' + b.version + ')'
    );
  }));
  el.querySelectorAll('[data-core-block]').forEach(btn => btn.addEventListener('click', () => selectCoreBlock(btn.getAttribute('data-core-block'))));
}

async function selectCoreBlock(blockName) {
  coreMemState.selectedBlock = blockName;
  renderCoreMemoryCards();
  const blk = await fetchJsonOr('/v1/core-memory/' + encodeURIComponent(blockName), null);
  if (!blk) return;
  byId('coreBlockName').textContent = blk.block;
  byId('coreBlockVersion').textContent = 'v' + blk.version + ' · max ' + blk.max_chars + ' chars';
  byId('coreBlockVersion').dataset.version = String(blk.version);
  byId('coreBlockVersion').dataset.maxChars = String(blk.max_chars || 4000);
  byId('coreBlockContent').value = blk.content || '';
  const hist = await fetchJsonOr('/v1/core-memory/' + encodeURIComponent(blockName) + '/history', null);
  const hEl = byId('coreBlockHistory');
  const rows = hist ? (hist.history || hist.versions || (Array.isArray(hist) ? hist : [])) : [];
  if (!rows.length) { setDom(hEl, h('div', { class: 'muted small' }, 'No prior revisions yet.')); return; }
  setDom(hEl, rows.slice(0, 6).map(v => h('div', { class: 'event-item' },
    h('strong', null, 'v' + v.version), ' · ' + (v.reason || 'update') + ' · sha=' + String(v.content_sha256 || '').slice(0, 10),
    h('div', { class: 'small muted' }, String(v.content || '').slice(0, 120))
  )));
}

async function loadCoreMemoryTab() {
  const data = await fetchJsonOr('/v1/core-memory', null);
  coreMemState.blocks = data ? (data.blocks || (Array.isArray(data) ? data : [])) : [];
  renderCoreMemoryCards();
  const first = coreMemState.blocks.find(b => b.block === coreMemState.selectedBlock) || coreMemState.blocks[0];
  if (first) await selectCoreBlock(first.block);
}

async function saveCoreBlock() {
  const name = coreMemState.selectedBlock;
  const ver = Number(byId('coreBlockVersion').dataset.version || '0');
  const maxChars = Number(byId('coreBlockVersion').dataset.maxChars || '4000');
  const resp = await apiFetch('/v1/core-memory/' + encodeURIComponent(name), {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      content: byId('coreBlockContent').value,
      max_chars: maxChars,
      expected_version: ver,
      reason: byId('coreBlockReason').value.trim() || 'ui_core_memory_update',
    }),
  });
  const msg = byId('coreBlockMsg');
  if (!resp.ok) {
    setDom(msg, msgSpan('#f87171', 'HTTP ' + resp.status + ': ' + await resp.text()));
    return;
  }
  const saved = await resp.json();
  setDom(msg, msgSpan('#22c55e', '✓ Saved ' + saved.block + ' v' + saved.version));
  showToast('Core memory updated: ' + saved.block + ' v' + saved.version);
  await loadCoreMemoryTab();
}

function renderContextPackResult(data, fallbackBudget) {
  const used = data.tokens_used || 0, cap = Math.max(1, data.token_budget || fallbackBudget);
  const pct = Math.min(100, Math.round((used / cap) * 100));
  const s = data.sections || {};
  byId('ctxBudgetFill').style.width = pct + '%';
  setDom(byId('ctxPackMeta'),
    pillEl('cyan', used + ' / ' + cap + ' tokens (' + pct + '%)'), ' ',
    pillEl('', 'preflight: ' + (s.preflight_tokens ?? 0)), ' ',
    pillEl('', 'core: ' + (s.core_memory_tokens ?? 0)), ' ',
    pillEl('', 'recalled: ' + (s.recalled_tokens ?? 0)));
  byId('ctxPackPreview').textContent = data.compiled_prompt || '';
}

async function runContextPackPreview() {
  const budget = Math.max(128, Number(byId('ctxPackBudget').value) || 2000);
  const resp = await postJson('/v1/context/pack', {
    query_text: byId('ctxPackQuery').value.trim() || 'cortex memory architecture',
    session_id: 'ui-context-pack', token_budget: budget,
    include_core_blocks: ['persona', 'user_profile', 'active_project', 'operating_rules'],
    include_preflight: byId('ctxIncludePreflight').checked, top_k: 10,
  });
  if (!resp.ok) { setDom(byId('ctxPackMeta'), msgSpan('#f87171', 'HTTP ' + resp.status + ': ' + await resp.text())); return; }
  renderContextPackResult(await resp.json(), budget);
}

async function runPreflightRouteTest() {
  const message = byId('pfMessageInput').value.trim();
  const out = byId('pfRouteResult');
  const resp = await postJson('/v1/preflight/route', { session_id: 'ui-preflight', message, budget: 12 });
  if (!resp.ok) { setDom(out, msgSpan('#f87171', 'HTTP ' + resp.status + ': ' + await resp.text())); return; }
  const data = await resp.json();
  setDom(out,
    h('div', { class: 'row', style: 'margin-bottom:6px;' },
      pillEl(engineClass(data.engine).replace('pill ', ''), 'engine: ' + (data.engine || 'rust')),
      pillEl('cyan', fmtLatency(data.elapsed_ms)),
      pillEl('', (data.picks || []).length + ' picks')
    ),
    h('pre', { class: 'yaml-preview', style: 'max-height:170px;' }, data.block || '(empty preflight block)')
  );
}

async function runPreflightCheckTest() {
  const out = byId('pfCheckResult');
  let args = {};
  const rawArgs = byId('pfArgsInput').value.trim();
  if (rawArgs) {
    try { args = JSON.parse(rawArgs); } catch { setDom(out, msgSpan('#f87171', 'Invalid JSON arguments')); return; }
  }
  const resp = await postJson('/v1/preflight/check', {
    session_id: 'ui-preflight',
    tool_name: byId('pfToolInput').value.trim() || 'mcp__openai__create_api_key',
    arguments: args,
    user_message: byId('pfMessageInput').value.trim(),
    prior_calls: [],
  });
  if (!resp.ok) { setDom(out, msgSpan('#f87171', 'HTTP ' + resp.status + ': ' + await resp.text())); return; }
  const r = await resp.json();
  const cls = r.allowed ? 'live' : 'danger';
  setDom(out,
    h('div', { class: 'event-item ' + (r.allowed ? 'ok' : 'threat') },
      pillEl(cls, r.allowed ? 'ALLOW' : 'DENY'), ' ',
      r.rule_id ? pillEl('warn', 'rule: ' + r.rule_id) : null, ' ',
      r.fail_closed ? pillEl('danger', 'fail-closed') : null,
      h('div', { class: 'small', style: 'margin-top:5px;' }, r.message || (r.allowed ? 'Action permitted.' : 'Blocked by Preflight gate.'))
    )
  );
}

function bindSelfImproveEvents() {
  const btnRefresh = byId('btnPsiRefresh');
  if (!btnRefresh) return;
  btnRefresh.addEventListener('click', loadSelfImproveTab);
  byId('btnPsiRunCycle').addEventListener('click', () => runSelfImproveCycle(null));
  byId('btnPsiTestBlock').addEventListener('click', () => runSelfImproveCycle({
    run_psi: false, run_rsi: true, rsi_level: 3, sandbox: true,
    action_kind: 'weight_rewrite', note: 'ui_verify_fail_closed_gate',
  }));
}

function bindSotaCoreEvents() {
  const btnSave = byId('btnCoreSave');
  if (!btnSave) return;
  btnSave.addEventListener('click', saveCoreBlock);
  byId('btnCoreReload').addEventListener('click', loadCoreMemoryTab);
  byId('btnCtxPack').addEventListener('click', runContextPackPreview);
  byId('btnPfRoute').addEventListener('click', runPreflightRouteTest);
  byId('btnPfCheck').addEventListener('click', runPreflightCheckTest);
}
