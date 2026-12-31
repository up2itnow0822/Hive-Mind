function renderEntAuditAndFleet(audRows, ver, flt) {
  if (ver) {
    const b = byId('entAuditVerifyBadge');
    b.textContent = ver.verified ? 'VERIFIED (' + ver.entries_checked + ' entries, ' + ver.checkpoints_checked + ' checkpoints)' : 'TAMPER DETECTED (' + (ver.errors || []).length + ')';
    b.className = ver.verified ? 'pill live' : 'pill danger';
  }
  if (audRows) {
    const audEl = byId('entAuditList');
    if (!audRows.length) setDom(audEl, h('div', { class: 'muted' }, 'No enterprise audit entries recorded yet.'));
    else setDom(audEl, audRows.map(r => h('div', { class: 'event-item' }, '[#' + r.seq + '] ', h('strong', null, r.action), ' (' + r.outcome + ') · ' + r.actor + '/' + r.role + ' · tenant=' + r.tenant_id + ' · hash=' + String(r.entry_hash || '').slice(0, 12) + '...')));
  }
  if (flt) {
    byId('entFleetBadge').textContent = flt.total_enrolled + ' enrolled';
    setDom(byId('entFleetSummary'),
      'Compliant: ', h('strong', null, String(flt.compliant_nodes)),
      ' · Drifted: ', h('strong', { style: 'color:#f59e0b' }, String(flt.drifted_nodes)),
      ' · Offline: ', h('strong', null, String(flt.offline_nodes)),
      ' · Revoked: ', h('strong', { style: 'color:#f87171' }, String(flt.revoked_nodes)),
      ' · Active Policy: ', h('code', null, flt.active_policy_version || 'none'));
  }
}

function buildMarketRow(c, installed, revoked) {
  const isRev = revoked.has(c.id), isInst = installed.has(c.id);
  const badge = isRev ? pillEl('danger', 'revoked') : (isInst ? pillEl('live', 'installed') : pillEl('', 'verified ed25519'));
  const btn = (!isRev && !isInst) ? h('button', { class: 'sec', 'data-market-id': c.id }, 'Install') : null;
  const scopes = (c.required_scopes || []).join(', ');
  return h('div', { class: 'event-item', style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;' },
    h('div', null, h('strong', null, c.name), ' ', h('code', null, 'v' + c.version), ' ', badge, h('br'), h('span', { class: 'muted' }, c.description + ' · scopes: ' + scopes)), btn);
}

function renderEntAnalyticsAndMarket(ana, mkt) {
  if (ana) {
    const cohorts = ana.published_cohorts || [];
    const list = cohorts.length
      ? h('div', { style: 'margin-top:6px;' }, cohorts.map(c => h('div', { class: 'event-item' }, h('strong', null, c.cohort_tag), ' · contributors=' + c.distinct_contributors + ' · memories=' + c.active_memories + ' · reuse=' + (c.reuse_rate * 100).toFixed(1) + '% · meanQ=' + c.mean_q_value.toFixed(3))))
      : h('div', { class: 'muted', style: 'margin-top:4px;' }, 'No cohorts currently meet k ≥ 5 distinct contributors.');
    setDom(byId('entAnalyticsBox'), 'Scope: ', h('code', null, ana.tenant_scope), ' · Enforced k-floor: ', h('strong', null, 'k ≥ ' + ana.k_anonymity_threshold),
      ' · Suppressed (<k): ', h('strong', null, String(ana.suppressed_small_cohorts)), ' · Excluded revoked/deleted: ', h('strong', null, String(ana.excluded_revoked_or_deleted)), list);
  }
  if (!mkt) return;
  const installed = new Set((mkt.installed || []).filter(i => i.enabled).map(i => i.id));
  const revoked = new Set((mkt.revocations || []).map(r => r.id));
  setDom(byId('entMarketplaceList'), (mkt.catalog || []).map(c => buildMarketRow(c, installed, revoked)));
}

async function loadEnterpriseTab() {
  const [who, tenants, audRows, ver, flt, ana, mkt] = await Promise.all([
    fetchJsonOr('/v1/enterprise/whoami', null),
    fetchJsonOr('/v1/enterprise/tenants', null),
    fetchJsonOr('/v1/enterprise/audit?limit=20', null),
    fetchJsonOr('/v1/enterprise/audit/verify', null),
    fetchJsonOr('/v1/enterprise/fleet/drift', null),
    fetchJsonOr('/v1/enterprise/analytics/learning', null),
    fetchJsonOr('/v1/enterprise/marketplace', null),
  ]);
  if (who) byId('entWhoamiBadge').textContent = who.role + ' · tenant=' + (who.effective_tenant || who.tenant_id);
  if (tenants) {
    const cur = sessionStorage.getItem('hive_tenant_id') || '';
    setDom(byId('entTenantSelect'), h('option', { value: '' }, 'All Visible Tenants'),
      tenants.map(t => h('option', { value: t.tenant_id, selected: t.tenant_id === cur }, t.tenant_id + ' (' + t.display_name + ')')));
  }
  renderEntAuditAndFleet(audRows, ver, flt);
  renderEntAnalyticsAndMarket(ana, mkt);
}

function bindGlobalControls() {
  document.querySelectorAll('.tab-btn').forEach(btn => btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab'))));
  byId('btnTour').addEventListener('click', () => byId('tourBanner').classList.toggle('open'));
  byId('btnCloseTour').addEventListener('click', () => byId('tourBanner').classList.remove('open'));
  byId('btnRunTour').addEventListener('click', runLiveTour);
  byId('btnCleanupTour').addEventListener('click', cleanupTourNotes);
  byId('btnBackup').addEventListener('click', triggerBackup);
  byId('btnSleep').addEventListener('click', triggerSleep);
  byId('btnRefresh').addEventListener('click', refreshAll);
  byId('btnRecall').addEventListener('click', runRecall);
  byId('btnIngest').addEventListener('click', quickIngest);
  byId('btnSaveConsent').addEventListener('click', saveConsent);
  byId('btnInspSearch').addEventListener('click', () => { inspOffset = 0; loadInspectorPage(); });
  for (const id of ['inspTier', 'inspPrivacy', 'inspSort', 'inspIncludeDeleted']) {
    byId(id).addEventListener('change', () => { inspOffset = 0; loadInspectorPage(); });
  }
  byId('btnInspPrev').addEventListener('click', () => { inspOffset = Math.max(0, inspOffset - INSP_LIMIT); loadInspectorPage(); });
  byId('btnInspNext').addEventListener('click', () => { inspOffset += INSP_LIMIT; loadInspectorPage(); });
}

function bindSecondaryTabActions() {
  byId('btnScanConflicts').addEventListener('click', async () => { await apiFetch('/v1/contradictions/scan', { method: 'POST' }); await loadContradictions(); await refreshAll(); });
  byId('conflictStatusFilter').addEventListener('change', loadContradictions);
  byId('btnRevokeSource').addEventListener('click', async () => {
    const sid = byId('revokeSourceInput').value.trim(), el = byId('revokeResult');
    if (!sid) return;
    const resp = await postJson('/v1/provenance/sources/revoke', { source_id: sid, reason: byId('revokeReasonInput').value.trim() || 'operator_revocation', actor: 'ui-operator' });
    if (!resp.ok) { setDom(el, msgSpan('#f87171', 'Revocation failed: ' + await resp.text())); return; }
    const rec = await resp.json();
    setDom(el, msgSpan('#22c55e', '✓ Transitively revoked ' + rec.source_id + ' · primary=' + rec.affected_engram_ids.length + ' · derived=' + rec.derived_engram_ids.length));
    byId('revokeSourceInput').value = '';
    await loadProvenanceTab(); await refreshAll();
  });
  byId('btnTraceProv').addEventListener('click', async () => {
    const eid = byId('provEngramIdInput').value.trim(), el = byId('provChainResult');
    if (!eid) return;
    const resp = await apiFetch('/v1/engrams/' + encodeURIComponent(eid) + '/provenance');
    if (!resp.ok) { setDom(el, h('div', { class: 'event-item threat' }, 'Not found: ' + eid)); return; }
    setDom(el, (await resp.json()).map(n => h('div', { class: 'event-item' }, h('strong', null, 'depth=' + n.depth), ' · ' + String(n.engram_id).slice(0, 12) + ' [' + n.provenance.source_type + ':' + n.provenance.source_id + ']', h('br'), n.content_preview)));
  });
  byId('btnRefreshRoi').addEventListener('click', loadRoiTab);
  byId('btnExportRoiJson').addEventListener('click', () => { if (lastRoiJson) downloadBlob(JSON.stringify(lastRoiJson, null, 2), 'hive-roi-report.json', 'application/json'); });
  byId('btnExportRoiCsv').addEventListener('click', async () => { const r = await apiFetch('/v1/analytics/roi?format=csv'); if (r.ok) downloadBlob(await r.text(), 'hive-roi-report.csv', 'text/csv;charset=utf-8'); });
}

async function runMigExport() {
  const resp = await postJson('/v1/migrate/export', { format: byId('migExportFormat').value });
  if (!resp.ok) return;
  const data = await resp.json();
  byId('migExportMeta').textContent = 'Exported ' + data.exported_count + ' memories (excluded revoked/deleted/secrets: ' + data.excluded_revoked_or_deleted + ') · sha256=' + data.payload_sha256.slice(0, 16) + '... · lossy_mappings=' + (data.lossy_mappings || []).length;
  byId('migExportOutput').value = data.payload;
}

async function runMigImport() {
  const payload = byId('migImportInput').value, el = byId('migImportResult');
  if (!payload.trim()) return;
  const resp = await postJson('/v1/migrate/import', { format: byId('migImportFormat').value, payload, dry_run: byId('migDryRun').checked, max_privacy_tier: byId('migPrivacyCeiling').value || null, actor: 'ui-operator' });
  if (!resp.ok) { setDom(el, msgSpan('#f87171', 'Import failed: ' + await resp.text())); return; }
  const job = await resp.json();
  setDom(el, msgSpan('#22c55e', '✓ Job ' + job.job_id + ' [' + job.status + ']: imported=' + job.imported_count + ', duplicates=' + job.skipped_duplicates + ', rejected_secrets_or_revoked=' + job.rejected_secrets_or_revoked + ', privacy_clamped=' + job.privacy_widening_blocked + ', lossy=' + (job.lossy_mappings || []).length));
  await loadMigrationJobs(); await refreshAll();
}

async function runCreateTenant() {
  const tid = byId('entNewTenantId').value.trim(), el = byId('entTenantStatus');
  if (!tid) return;
  const r = await postJson('/v1/enterprise/tenants', { tenant_id: tid, display_name: byId('entNewTenantName').value.trim() || tid });
  if (!r.ok) { setDom(el, msgSpan('#f87171', await r.text())); return; }
  setDom(el, msgSpan('#22c55e', 'Created tenant ' + tid));
  byId('entNewTenantId').value = ''; byId('entNewTenantName').value = '';
  await loadEnterpriseTab();
}

function bindMigrationAndEnterprise() {
  byId('btnMigExport').addEventListener('click', runMigExport);
  byId('btnMigImport').addEventListener('click', runMigImport);
  byId('entMarketplaceList').addEventListener('click', async (ev) => {
    const btn = ev.target?.closest ? ev.target.closest('button[data-market-id]') : null;
    if (!btn) return;
    if ((await postJson('/v1/enterprise/marketplace/install', { integration_id: btn.getAttribute('data-market-id') })).ok) await loadEnterpriseTab();
  });
  byId('btnEntRefresh').addEventListener('click', loadEnterpriseTab);
  byId('entTenantSelect').addEventListener('change', (ev) => {
    if (ev.target.value) sessionStorage.setItem('hive_tenant_id', ev.target.value);
    else sessionStorage.removeItem('hive_tenant_id');
    refreshAll(); loadEnterpriseTab();
  });
  byId('btnEntCreateTenant').addEventListener('click', runCreateTenant);
  byId('btnEntVerifyAudit').addEventListener('click', loadEnterpriseTab);
  byId('btnEntCheckpoint').addEventListener('click', async () => { await apiFetch('/v1/enterprise/audit/checkpoint', { method: 'POST' }); await loadEnterpriseTab(); });
}

function handleWsMessage(msg) {
  let ev;
  try { ev = JSON.parse(msg.data); } catch { return; }
  const feed = byId('eventFeed'), et = String(ev.event_type || '');
  const cls = et === 'threat_quarantined' ? 'threat' : et === 'reconfigured' ? 'reconfig' : '';
  feed.prepend(h('div', { class: 'event-item ' + cls }, '[' + new Date().toLocaleTimeString() + '] ' + et + ': ' + JSON.stringify(ev)));
  while (feed.children.length > 40) feed.removeChild(feed.lastChild);
  if (activeTab === 'inbox' && /inbox_item_/i.test(et.replace(/([a-z])([A-Z])/g, '$1_$2'))) loadInboxTab();
  if (activeTab === 'recall-lab' && /serendipity_discovered/i.test(et.replace(/([a-z])([A-Z])/g, '$1_$2'))) loadSerendipity();
  scheduleRefresh();
}

function connectWs() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws', badge = byId('wsState');
  if (sessionStorage.getItem('hive_api_token')) {
    badge.textContent = 'WS: bearer-poll';
    badge.className = 'pill live';
    if (!bearerPollTimer) bearerPollTimer = setInterval(refreshAll, 5000);
    return;
  }
  if (bearerPollTimer) { clearInterval(bearerPollTimer); bearerPollTimer = null; }
  const ws = new WebSocket(proto + '://' + location.host + '/v1/events');
  ws.onopen = () => { badge.textContent = 'WS: live'; badge.className = 'pill live'; };
  ws.onclose = () => { badge.textContent = 'WS: reconnecting'; badge.className = 'pill'; setTimeout(connectWs, 1500); };
  ws.onmessage = handleWsMessage;
}

bindGlobalControls();
bindSecondaryTabActions();
bindMigrationAndEnterprise();
bindCortexEvents();
bindSpatialCanvasEvents();
bindBasesEvents();
bindInboxEvents();
bindRecallLabEvents();
bindWebglControls();
bindSelfImproveEvents();
bindSotaCoreEvents();
resizeCortexCanvas();
refreshAll().then(() => { if (cortex.nodes.length) fitCortexView(0); loadSerendipity(); });
connectWs();
requestAnimationFrame(stepAndDrawGraph);
