function buildAssertionBox(label, engram) {
  return h('div', { class: 'side-box' },
    h('strong', null, label), ' ',
    engram ? [tierBadgeEl(engram.tier), ' Q=' + engram.q_value.toFixed(2)] : null,
    h('div', { style: 'margin-top:4px;' }, engram ? engram.content : '[missing]'),
    h('div', { class: 'muted mono', style: 'font-size:0.69rem;margin-top:4px;' }, 'src=' + (engram?.provenance?.source_id || 'unknown'))
  );
}

function buildConflictCard(item) {
  const res = item.resolution, a = item.engram_a, b = item.engram_b;
  const mkBtn = (act, label, cls, win) => h('button', { class: cls, 'data-action': 'resolve-conflict', 'data-id': res.id, 'data-conflict-action': act, 'data-winner': win || null }, label);
  return h('div', { class: 'conflict-card' },
    h('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;' },
      h('div', null, pillEl('warn', res.conflict_kind), ' ', pillEl(res.status === 'open' ? 'danger' : 'live', res.status), ' ', h('span', { class: 'mono muted', style: 'font-size:0.72rem;margin-left:6px;' }, res.id + ' · ' + res.reason)),
      h('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;' },
        a ? mkBtn('supersede', 'Supersede → Keep A', 'sec', a.id) : null,
        b ? mkBtn('supersede', 'Supersede → Keep B', 'sec', b.id) : null,
        mkBtn('retain_both', 'Retain Both', 'sec'),
        mkBtn('defer', 'Defer', 'sec'),
        res.status !== 'open' ? mkBtn('reverse', 'Reverse', 'sec danger') : null
      )
    ),
    h('div', { class: 'even-col' }, buildAssertionBox('Assertion A', a), buildAssertionBox('Assertion B', b)),
    h('div', { class: 'row', style: 'margin-top:8px;margin-bottom:0;' }, h('input', { id: 'merge-text-' + res.id, type: 'text', placeholder: 'Optional merged synthesis statement citing both A and B...' }), mkBtn('merge', 'Merge Synthesis', 'sec good'))
  );
}

async function loadContradictions() {
  const status = byId('conflictStatusFilter').value;
  const r = await apiFetch(status ? '/v1/contradictions?status=' + encodeURIComponent(status) : '/v1/contradictions');
  const el = byId('conflictList');
  if (!r.ok) { setDom(el, h('div', { class: 'muted' }, 'Contradictions unavailable (HTTP ' + r.status + ').')); return; }
  const list = await r.json();
  if (!list.length) { setDom(el, h('div', { class: 'muted' }, 'No contradictions recorded matching filter. Click "Scan Active Memories" to scan.')); return; }
  setDom(el, list.map(buildConflictCard));
}

async function loadProvenanceTab() {
  const [revs, muts] = await Promise.all([fetchJsonOr('/v1/provenance/revocations', []), fetchJsonOr('/v1/audit/mutations?limit=30', [])]);
  const revEl = byId('revokedSourcesList'), mutEl = byId('mutationAuditFeed');
  if (!revs.length) setDom(revEl, h('div', { class: 'event-item ok' }, 'No sources have been revoked.'));
  else setDom(revEl, revs.map(r => h('div', { class: 'event-item threat' }, h('strong', null, r.source_id), ' (by ' + r.actor + ')', h('br'), 'primary=' + (r.affected_engram_ids || []).length + ' · derived=' + (r.derived_engram_ids || []).length + ' · reason=' + r.reason)));
  if (!muts.length) setDom(mutEl, h('div', { class: 'event-item' }, 'No operator mutations recorded yet.'));
  else setDom(mutEl, muts.map(m => h('div', { class: 'event-item' }, h('strong', null, m.action), ' on ' + String(m.engram_id).slice(0, 12) + ' by ' + m.actor, h('br'), 'reason=' + m.reason + (m.after_summary ? ' · ' + m.after_summary : ''))));
}

function buildRoiRow(w) {
  return h('tr', null,
    h('td', null, h('strong', null, w.workflow)),
    h('td', { class: 'mono' }, '$' + w.no_memory.total_cost_usd.toFixed(4) + ' (' + (w.no_memory.success_rate * 100).toFixed(0) + '%)'),
    h('td', { class: 'mono' }, '$' + w.flat_rag.total_cost_usd.toFixed(4) + ' (' + (w.flat_rag.success_rate * 100).toFixed(0) + '%)'),
    h('td', { class: 'mono' }, '$' + w.hive_mind.total_cost_usd.toFixed(4) + ' (op $' + w.hive_mind.hive_operating_cost_usd.toFixed(4) + ' · ' + (w.hive_mind.success_rate * 100).toFixed(0) + '%)'),
    h('td', { class: 'mono', style: 'color:var(--green)' }, w.net_cost_reduction_vs_no_memory_pct.toFixed(1) + '%'),
    h('td', { class: 'mono' }, (w.quality_delta_vs_no_memory_pp >= 0 ? '+' : '') + w.quality_delta_vs_no_memory_pp.toFixed(1) + ' pp')
  );
}

function renderRoiPricing(p) {
  const parts = [
    'in=$' + p.input_usd_per_1m_tokens + '/1M',
    'cached=$' + p.cached_input_usd_per_1m_tokens + '/1M',
    'out=$' + p.output_usd_per_1m_tokens + '/1M',
    'embed=$' + p.embedding_usd_per_1m_tokens + '/1M',
    'hive_op=$' + p.hive_infra_usd_per_1k_ops + '/1k ops',
  ];
  return 'Pricing (' + (p.effective_date || 'n/a') + ' · ' + (p.model_name || 'matched') + '): ' + parts.join(', ');
}

function renderRoiCards(rep) {
  const qd = rep.overall_quality_delta_pp || 0;
  const hm = rep.overall_hive_mind || {};
  setDom(byId('roiSummaryGrid'),
    kpiCardEl('Telemetry Records', String(rep.total_telemetry_records || 0)),
    kpiCardEl('Net Cost Reduction', (rep.overall_net_cost_reduction_pct || 0).toFixed(1) + '%', 'color:var(--green)'),
    kpiCardEl('Quality Delta', (qd >= 0 ? '+' : '') + qd.toFixed(1) + ' pp'),
    kpiCardEl('Net Savings (USD)', '$' + (rep.overall_net_savings_usd || 0).toFixed(4)),
    kpiCardEl('HIVE Operating Cost', '$' + (hm.hive_operating_cost_usd || 0).toFixed(4)),
    kpiCardEl('Cost / Success Task', '$' + (hm.cost_per_successful_task_usd || 0).toFixed(4))
  );
}

async function loadRoiTab() {
  const r = await apiFetch('/v1/analytics/roi');
  if (!r.ok) { byId('roiPricingNote').textContent = 'ROI telemetry unavailable (HTTP ' + r.status + ').'; return; }
  const rep = await r.json();
  lastRoiJson = rep;
  byId('roiPricingNote').textContent = renderRoiPricing(rep.pricing || {});
  renderRoiCards(rep);
  const wfs = rep.workflows || [], tbody = byId('roiWorkflowRows');
  setDom(tbody, wfs.length ? wfs.map(buildRoiRow) : h('tr', null, h('td', { colspan: '6', class: 'muted' }, 'No matched-task ROI telemetry recorded yet. POST /v1/analytics/roi/record or run hive-bench.')));
}

async function loadMigrationJobs() {
  const r = await apiFetch('/v1/migrate/jobs'), el = byId('migJobsList');
  if (!r.ok) { setDom(el, h('div', { class: 'event-item' }, 'Migration jobs unavailable (HTTP ' + r.status + ').')); return; }
  const jobs = await r.json();
  if (!jobs.length) { setDom(el, h('div', { class: 'event-item' }, 'No migration jobs recorded yet.')); return; }
  setDom(el, jobs.map(j => h('div', { class: 'event-item ' + (j.status === 'completed' ? 'ok' : j.status === 'rolled_back' ? 'reconfig' : '') },
    h('strong', null, j.job_id), ' [' + j.format + ' · ' + j.status + ']', h('br'),
    'imported=' + j.imported_count + ' · dups=' + j.skipped_duplicates + ' · rejected_secrets=' + j.rejected_secrets_or_revoked + ' · privacy_clamped=' + j.privacy_widening_blocked,
    j.status === 'completed' ? [' ', h('button', { class: 'sec danger', 'data-action': 'rollback-migration', 'data-id': j.job_id }, 'Rollback')] : null
  )));
}

async function saveConsent() {
  const resp = await postJson('/v1/federation/consent', {
    mode: byId('consentModeSelect').value,
    allow_peer_recall: byId('chkRecall').checked, allow_fl_updates: byId('chkFl').checked,
    allow_gossip: byId('chkGossip').checked, allow_peer_discovery: byId('chkDiscovery').checked,
    strip_query_metadata: byId('chkStripMeta').checked, updated_by: 'ui-operator',
  });
  if (!resp.ok) { setDom(byId('backupStatus'), msgSpan('#f87171', 'Policy update failed (' + resp.status + '): ' + await resp.text())); return; }
  consentDirty = false;
  refreshAll();
}

async function triggerBackup() {
  const el = byId('backupStatus');
  el.textContent = 'Creating & verifying anchored online SQLite snapshot...';
  const resp = await postJson('/v1/admin/backup', { include_key: false });
  if (!resp.ok) { setDom(el, msgSpan('#f87171', '✗ Backup failed (' + resp.status + '): ' + await resp.text())); return; }
  const rep = await resp.json(), v = rep.verification || {};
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

async function readTourEgress(label) {
  const r = await apiFetch('/v1/audit/egress?limit=5');
  if (!r.ok) throw new Error(label + ' read failed: HTTP ' + r.status);
  const j = await r.json();
  if (!isFiniteNum(j.total_bytes_sent)) throw new Error(label + ' missing finite numeric total_bytes_sent');
  return j.total_bytes_sent;
}

async function tourSeedPair(runTag) {
  const base = { kind: 'procedural', tier: 'short', privacy_tier: 'local_only', tags: ['demo-tour-disposable', runTag], importance: 5 };
  const rBad = await postJson('/v1/ingest', { ...base, content: 'Fix ' + runTag + ' connection pool exhaustion workaround: restart API containers every hour.' });
  if (!rBad.ok) throw new Error('ingest bad note failed: HTTP ' + rBad.status);
  const bad = await rBad.json();
  lastTourIds.push(bad.id);
  byId('btnCleanupTour').style.display = 'inline-block';
  const rGood = await postJson('/v1/ingest', { ...base, content: 'Fix ' + runTag + ' connection pool exhaustion: enable PgBouncer transaction pooling with max_client_conn=400.' });
  if (!rGood.ok) throw new Error('ingest good note failed: HTTP ' + rGood.status);
  const good = await rGood.json();
  lastTourIds.push(good.id);
  return { bad, good };
}

async function tourBaselineRecall(tourQuery, runTag, pair, bytesBefore) {
  const r = await postJson('/v1/recall', { query_text: tourQuery, tags: [runTag], session_id: 'tour-agent-b', top_k: 6, include_peers: false });
  if (!r.ok) throw new Error('recall failed: HTTP ' + r.status);
  const rec = await r.json();
  const goodRank = rec.winners.findIndex(w => w.engram_id === pair.good.id) + 1;
  const badRank = rec.winners.findIndex(w => w.engram_id === pair.bad.id) + 1;
  const hitGood = rec.winners.find(w => w.engram_id === pair.good.id);
  const hitBad = rec.winners.find(w => w.engram_id === pair.bad.id);
  if (!hitGood || !hitBad) throw new Error('recall did not retrieve both seeded tour IDs');
  if (badRank !== 1 || goodRank !== 2) throw new Error('expected baseline bad=#1 and fix=#2 (got bad=#' + badRank + ', fix=#' + goodRank + ')');
  const delta = (await readTourEgress('egress re-read')) - bytesBefore;
  if (delta !== 0 || rec.peers_queried !== 0) throw new Error('unexpected outbound traffic: ' + delta + 'B, peers=' + rec.peers_queried);
  return { rec, goodRank, badRank, hitGood, hitBad, delta };
}

async function tourRunFeedback(queryId, pair) {
  for (let i = 0; i < 3; i++) {
    const g = await postJson('/v1/feedback', { query_id: queryId, engram_id: pair.good.id, reward: 1.0, session_id: 'tour-eval-' + i });
    if (!g.ok) throw new Error('positive feedback failed: HTTP ' + g.status);
    const b = await postJson('/v1/feedback', { query_id: queryId, engram_id: pair.bad.id, reward: -1.0, session_id: 'tour-eval-' + i });
    if (!b.ok) throw new Error('negative feedback failed: HTTP ' + b.status);
  }
}

function renderTourBackupResult(s4, bRep) {
  const v = bRep.verification || {};
  const ok = Boolean(v.passed && v.signer_identity_anchored && v.undeclared_artifacts_clean && v.recall_probe_ok);
  const detail = ok ? bRep.snapshot_name + ' · Ed25519+Anchored+SHA256+RecallProbe OK' : (v.errors || ['verification failed']).join('; ');
  setTourStep(s4, ok ? 'done' : 'fail', ok ? '4. Anchored Backup ✓' : '4. Anchored Backup ✗ FAILED', detail, ok ? '#22c55e' : '#f87171');
}

async function tourVerifyBackupStep(s4) {
  const bResp = await postJson('/v1/admin/backup', { include_key: false });
  if (bResp.ok) { renderTourBackupResult(s4, await bResp.json()); return; }
  const msg = await bResp.text();
  const isCfg = bResp.status === 400 || bResp.status === 403;
  const skipped = isCfg && msg.includes('--backup-dir');
  setTourStep(s4, skipped ? 'warn' : 'fail', skipped ? '4. Anchored Backup ⚠ SKIPPED' : '4. Anchored Backup ✗ FAILED', skipped ? msg : 'HTTP ' + bResp.status + ': ' + msg, skipped ? '#fbbf24' : '#f87171');
}

async function runLiveTour() {
  const s1 = byId('tourStep1'), s2 = byId('tourStep2'), s3 = byId('tourStep3'), s4 = byId('tourStep4');
  const runTag = 'tour-' + Math.random().toString(36).slice(2, 8);
  const tourQuery = 'How to fix ' + runTag + ' connection pool exhaustion workaround?';
  lastTourIds = [];
  try {
    const bytesBefore = await readTourEgress('egress telemetry');
    const pair = await tourSeedPair(runTag);
    setTourStep(s1, 'done', '1. Store Balanced Pair ✓', 'Stored ' + pair.bad.id.slice(0, 8) + ' & ' + pair.good.id.slice(0, 8) + ' (both short/procedural/imp=5/local_only)', '#22c55e');
    const base = await tourBaselineRecall(tourQuery, runTag, pair, bytesBefore);
    pulseIds = new Set([pair.good.id, pair.bad.id]);
    setTourStep(s2, 'done', '2. Baseline Recall ✓', 'Baseline: bad #' + base.badRank + ', fix #' + base.goodRank + ' (' + base.rec.latency_ms.toFixed(2) + 'ms · egress Δ=' + base.delta + ' B)', '#22c55e');
    await tourRunFeedback(base.rec.query_id, pair);
    const r2 = await postJson('/v1/recall', { query_text: tourQuery, tags: [runTag], session_id: 'tour-agent-c', top_k: 6, include_peers: false });
    if (!r2.ok) throw new Error('post-feedback recall failed: HTTP ' + r2.status);
    const rec2 = await r2.json();
    const afterRank = rec2.winners.findIndex(w => w.engram_id === pair.good.id) + 1;
    const hitG2 = rec2.winners.find(w => w.engram_id === pair.good.id), hitB2 = rec2.winners.find(w => w.engram_id === pair.bad.id);
    if (afterRank !== 1 || !hitG2 || hitG2.q_value <= base.hitGood.q_value) throw new Error('feedback did not rerank proven fix to #1');
    if (hitB2 && hitB2.q_value >= base.hitBad.q_value) throw new Error('negative feedback did not demote bad workaround Q');
    if ((await readTourEgress('final egress telemetry')) - bytesBefore !== 0) throw new Error('unexpected egress delta during learning phase');
    setTourStep(s3, 'done', '3. Outcome Reranking ✓', 'Fix promoted #' + base.goodRank + '→#1 · Q ' + base.hitGood.q_value.toFixed(2) + '→' + hitG2.q_value.toFixed(2) + ' vs bad ' + base.hitBad.q_value.toFixed(2) + '→' + (hitB2 ? hitB2.q_value.toFixed(2) : 'demoted') + ' (egress Δ=0 B)', '#22c55e');
    await tourVerifyBackupStep(s4);
  } catch (err) {
    setTourStep(s4, 'fail', 'Tour Assertion Failed ✗', err instanceof Error ? err.message : String(err), '#f87171');
  }
  refreshAll();
}

async function cleanupTourNotes() {
  const remaining = [];
  for (const id of lastTourIds) {
    try {
      const r = await postJson('/v1/engrams/' + encodeURIComponent(id) + '/hard-switch', { target: 'archived', lock: false, quarantine: false, reason: 'tour_cleanup' });
      if (!r.ok || (await r.json())?.transition?.to !== 'archived') remaining.push(id);
    } catch { remaining.push(id); }
  }
  lastTourIds = remaining;
  if (!remaining.length) byId('btnCleanupTour').style.display = 'none';
  else setTourStep(byId('tourStep4'), 'fail', 'Cleanup Incomplete ✗', remaining.length + ' tour note(s) failed archive transition', '#f87171');
  refreshAll();
}
