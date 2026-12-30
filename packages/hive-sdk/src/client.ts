import {
  BackupCreateReport,
  BackupCreateReportSchema,
  BackupSummary,
  BackupSummarySchema,
  BackupVerificationReport,
  BackupVerificationReportSchema,
  ContradictionStatus,
  CreateVaccineInput,
  EgressAuditReport,
  EgressAuditReportSchema,
  EngramCorrectionRequest,
  EngramListPage,
  EngramQueryFilter,
  EngramSummary,
  FederationMode,
  FederationPolicy,
  FederationPolicySchema,
  FeedbackInput,
  ForageAdmissionReport,
  ForageAdmissionReportSchema,
  ForageCandidate,
  HardSwitchRequest,
  IngestRequest,
  IngestRequestSchema,
  MemoryKind,
  MigrationFormat,
  MigrationImportRequest,
  NodeStatus,
  NodeStatusSchema,
  PrivacyTier,
  RecallCoalition,
  RecallCoalitionSchema,
  ResolveContradictionRequest,
  SlaBudget,
} from "./types.js";
import {
  BloodStatusResponse,
  CortexApi,
  SelfImproveCycleRequest,
  SelfImproveCycleResponse,
  SelfImproveStatusResponse,
  TurboRecallRequest,
  TurboRecallResponse,
} from "./cortex.js";
import { SotaApi } from "./sota.js";
import {
  ContextPackRequest,
  ContextPackResponse,
  CoreMemoryBlock,
  CoreMemoryHistoryResponse,
  CoreMemoryListResponse,
  CoreMemoryPutRequest,
  IngestConversationRequest,
  IngestConversationResponse,
  PreflightCheckRequest,
  PreflightCheckResponse,
  PreflightInventoryPutRequest,
  PreflightInventoryResponse,
  PreflightRecordRequest,
  PreflightRecordResponse,
  PreflightRouteRequest,
  PreflightRouteResponse,
  SelfImproveArchiveResponse,
  SelfImproveRestoreResponse,
} from "./sota-types.js";
import {
  GraphLayoutRequest,
  GraphLayoutResponse,
  GraphSnapshotQuery,
  GraphSnapshotResponse,
  InboxDecideRequest,
  InboxDecideResponse,
  InboxListQuery,
  InboxListResponse,
  JsonCanvas,
  SerendipityDiscoverRequest,
  SerendipityQuery,
  SerendipityResponse,
  VaultBasesEnvelope,
  VaultBasesQuery,
  VaultCanvasEnvelope,
  VaultCanvasImportRequest,
  VaultCanvasImportResponse,
  VaultCanvasQuery,
  VaultSyncRequest,
  VaultSyncResponse,
} from "./cortex-types.js";

/**
 * Structured HTTP error thrown by `HiveClient` whenever `hived` returns a non-2xx status.
 * Exposes the exact numeric HTTP `status` separately from response `body` so callers never
 * conflate server-error body strings with actual HTTP status codes (e.g. 500 vs 403).
 */
export class HiveHttpError extends Error {
  public readonly status: number;
  public readonly statusText: string;
  public readonly method: string;
  public readonly path: string;
  public readonly body: string;

  constructor(method: string, path: string, status: number, statusText: string, body: string) {
    super(`hived ${method} ${path} failed (${status}): ${body}`);
    this.name = "HiveHttpError";
    this.status = status;
    this.statusText = statusText;
    this.method = method;
    this.path = path;
    this.body = body;
  }
}

export class HiveClient {
  public readonly baseUrl: string;
  private readonly apiToken?: string;
  private readonly tenantId?: string;
  private readonly timeoutMs: number;
  private readonly cortex: CortexApi;
  private readonly sota: SotaApi;

  constructor(
    baseUrl = "http://127.0.0.1:7701",
    opts?: { apiToken?: string; tenantId?: string; timeoutMs?: number }
  ) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.apiToken = opts?.apiToken ?? process.env.HIVE_API_TOKEN;
    this.tenantId = opts?.tenantId ?? process.env.HIVE_TENANT_ID;
    this.timeoutMs = opts?.timeoutMs ?? 15_000;
    this.cortex = new CortexApi({
      requestJson: (p, i) => this.requestJson(p, i),
      requestText: (p) => this.requestText(p),
    });
    this.sota = new SotaApi({
      requestJson: (p, i) => this.requestJson(p, i),
      requestText: (p) => this.requestText(p),
    });
  }

  private async requestText(path: string): Promise<string> {
    const resp = await fetch(`${this.baseUrl}${path}`, {
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: this.authHeaders(),
    });
    if (!resp.ok) {
      const body = await resp.text();
      throw new HiveHttpError("GET", path, resp.status, resp.statusText, body);
    }
    return await resp.text();
  }

  private authHeaders(): Record<string, string> {
    const out: Record<string, string> = {};
    if (this.apiToken) out["authorization"] = `Bearer ${this.apiToken}`;
    if (this.tenantId) out["x-hive-tenant-id"] = this.tenantId;
    return out;
  }

  private async requestJson<T>(path: string, init?: RequestInit): Promise<T> {
    const method = init?.method ?? "GET";
    const resp = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      signal: init?.signal ?? AbortSignal.timeout(this.timeoutMs),
      headers: {
        "content-type": "application/json",
        ...this.authHeaders(),
        ...(init?.headers ?? {}),
      },
    });
    if (!resp.ok) {
      const body = await resp.text();
      throw new HiveHttpError(method, path, resp.status, resp.statusText, body);
    }
    return (await resp.json()) as T;
  }

  async health(): Promise<{ ok: boolean; service: string; version?: string }> {
    return this.requestJson("/health");
  }

  async status(): Promise<NodeStatus> {
    const raw = await this.requestJson<unknown>("/v1/status");
    return NodeStatusSchema.parse(raw);
  }

  async inspectEngramsPage(filter: EngramQueryFilter = {}): Promise<EngramListPage> {
    const params = new URLSearchParams();
    if (filter.q) params.set("q", filter.q);
    if (filter.tier) params.set("tier", filter.tier);
    if (filter.privacy) params.set("privacy", filter.privacy);
    if (filter.kind) params.set("kind", filter.kind);
    if (filter.source_id) params.set("source_id", filter.source_id);
    if (filter.author) params.set("author", filter.author);
    if (typeof filter.quarantined === "boolean") params.set("quarantined", String(filter.quarantined));
    if (filter.include_archived) params.set("include_archived", "true");
    if (filter.include_deleted) params.set("include_deleted", "true");
    if (filter.sort_by) params.set("sort_by", filter.sort_by);
    if (typeof filter.limit === "number") params.set("limit", String(filter.limit));
    if (typeof filter.offset === "number") params.set("offset", String(filter.offset));
    if (filter.tenant_id) params.set("tenant_id", filter.tenant_id);
    const qs = params.toString();
    return this.requestJson(qs ? `/v1/engrams?${qs}` : "/v1/engrams");
  }

  async listEngrams(filter?: EngramQueryFilter): Promise<EngramSummary[]> {
    const page = await this.inspectEngramsPage(filter);
    return Array.isArray(page) ? (page as unknown as EngramSummary[]) : page.items;
  }

  async inspectEngram(engramId: string): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/engrams/${encodeURIComponent(engramId)}`);
  }

  async correctEngram(engramId: string, req: EngramCorrectionRequest): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/engrams/${encodeURIComponent(engramId)}`, {
      method: "PATCH",
      body: JSON.stringify(req),
    });
  }

  async pinEngram(engramId: string, opts?: { actor?: string; reason?: string }): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/engrams/${encodeURIComponent(engramId)}/pin`, {
      method: "POST",
      body: JSON.stringify(opts ?? {}),
    });
  }

  async quarantineEngram(engramId: string, opts?: { actor?: string; reason?: string }): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/engrams/${encodeURIComponent(engramId)}/quarantine`, {
      method: "POST",
      body: JSON.stringify(opts ?? {}),
    });
  }

  async forgetEngram(engramId: string, opts?: { actor?: string; reason?: string }): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/engrams/${encodeURIComponent(engramId)}/forget`, {
      method: "POST",
      body: JSON.stringify(opts ?? {}),
    });
  }

  async deleteEngram(
    engramId: string,
    opts?: { hard?: boolean; actor?: string; reason?: string }
  ): Promise<Record<string, unknown>> {
    const params = new URLSearchParams();
    if (opts?.hard) params.set("hard", "true");
    if (opts?.actor) params.set("actor", opts.actor);
    if (opts?.reason) params.set("reason", opts.reason);
    const qs = params.toString();
    return this.requestJson(`/v1/engrams/${encodeURIComponent(engramId)}${qs ? `?${qs}` : ""}`, {
      method: "DELETE",
    });
  }

  async restoreEngram(engramId: string, opts?: { actor?: string; reason?: string }): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/engrams/${encodeURIComponent(engramId)}/restore`, {
      method: "POST",
      body: JSON.stringify(opts ?? {}),
    });
  }

  async getMutationAudit(opts?: { engramId?: string; limit?: number }): Promise<Array<Record<string, unknown>>> {
    const params = new URLSearchParams();
    if (opts?.engramId) params.set("engram_id", opts.engramId);
    if (opts?.limit) params.set("limit", String(opts.limit));
    const qs = params.toString();
    return this.requestJson(`/v1/audit/mutations${qs ? `?${qs}` : ""}`);
  }

  async listContradictions(status?: ContradictionStatus): Promise<Array<Record<string, unknown>>> {
    const qs = status ? `?status=${encodeURIComponent(status)}` : "";
    return this.requestJson(`/v1/contradictions${qs}`);
  }

  async scanContradictions(): Promise<Array<Record<string, unknown>>> {
    return this.requestJson("/v1/contradictions/scan", { method: "POST" });
  }

  async resolveContradiction(
    contradictionId: string,
    req: ResolveContradictionRequest
  ): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/contradictions/${encodeURIComponent(contradictionId)}/resolve`, {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  async getProvenanceChain(engramId: string): Promise<Array<Record<string, unknown>>> {
    return this.requestJson(`/v1/engrams/${encodeURIComponent(engramId)}/provenance`);
  }

  async listRevokedSources(): Promise<Array<Record<string, unknown>>> {
    return this.requestJson("/v1/provenance/revocations");
  }

  async revokeSource(
    sourceId: string,
    opts?: { reason?: string; actor?: string }
  ): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/provenance/sources/revoke", {
      method: "POST",
      body: JSON.stringify({
        source_id: sourceId,
        reason: opts?.reason ?? "sdk_source_revocation",
        actor: opts?.actor ?? "sdk-operator",
      }),
    });
  }

  async getRoiReport(): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/analytics/roi");
  }

  async exportRoiCsv(): Promise<string> {
    const resp = await fetch(`${this.baseUrl}/v1/analytics/roi?format=csv`, {
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: this.authHeaders(),
    });
    if (!resp.ok) {
      throw new HiveHttpError("GET", "/v1/analytics/roi?format=csv", resp.status, resp.statusText, await resp.text());
    }
    return await resp.text();
  }

  async recordRoiTelemetry(record: Record<string, unknown>): Promise<{ recorded: boolean }> {
    return this.requestJson("/v1/analytics/roi/record", {
      method: "POST",
      body: JSON.stringify(record),
    });
  }

  async exportMigration(
    format: MigrationFormat = "hive_portable_v1",
    maxPrivacyTier?: PrivacyTier
  ): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/migrate/export", {
      method: "POST",
      body: JSON.stringify({
        format,
        ...(maxPrivacyTier ? { max_privacy_tier: maxPrivacyTier } : {}),
      }),
    });
  }

  async importMigration(req: MigrationImportRequest): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/migrate/import", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  async listMigrationJobs(): Promise<Array<Record<string, unknown>>> {
    return this.requestJson("/v1/migrate/jobs");
  }

  async rollbackMigrationJob(jobId: string, actor = "sdk-operator"): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/migrate/jobs/${encodeURIComponent(jobId)}/rollback`, {
      method: "POST",
      body: JSON.stringify({ actor }),
    });
  }

  async ingest(input: IngestRequest): Promise<{
    id: string;
    tier: string;
    privacy_tier: string;
    q_value: number;
    edge_count: number;
    privacy_capped?: boolean;
    warning?: string;
  }> {
    const parsed = IngestRequestSchema.parse(input);
    return this.requestJson("/v1/ingest", {
      method: "POST",
      body: JSON.stringify(parsed),
    });
  }

  async link(
    fromId: string,
    toId: string,
    edgeType: "associates" | "causes" | "refines" | "contradicts" | "co_useful" | "derived_from" | "shortcut",
    weight = 0.8
  ): Promise<{ linked: boolean }> {
    return this.requestJson("/v1/link", {
      method: "POST",
      body: JSON.stringify({
        from_id: fromId,
        to_id: toId,
        edge_type: edgeType,
        weight,
      }),
    });
  }

  async recall(opts: {
    queryText: string;
    sessionId?: string;
    tags?: string[];
    desiredKind?: MemoryKind;
    sla?: SlaBudget;
    topK?: number;
    includePeers?: boolean;
  }): Promise<RecallCoalition> {
    const payload = {
      query_id: crypto.randomUUID(),
      query_text: opts.queryText,
      desired_kind: opts.desiredKind ?? null,
      tags: opts.tags ?? [],
      session_id: opts.sessionId ?? "default-session",
      caller_zone: "local",
      sla: opts.sla ?? "standard",
      top_k: opts.topK ?? 8,
      include_peers: opts.includePeers ?? false,
    };
    const raw = await this.requestJson<unknown>("/v1/recall", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    return RecallCoalitionSchema.parse(raw);
  }

  async feedback(ev: FeedbackInput): Promise<{ applied: boolean; tier_transition: unknown }> {
    return this.requestJson("/v1/feedback", {
      method: "POST",
      body: JSON.stringify({
        query_id: ev.query_id,
        engram_id: ev.engram_id,
        origin_node: ev.origin_node,
        reward: ev.reward,
        session_id: ev.session_id,
        co_recalled_ids: ev.co_recalled_ids ?? [],
        features: ev.features ?? null,
        bid_score: ev.bid_score ?? null,
      }),
    });
  }

  async hardSwitchTier(
    engramId: string,
    req: HardSwitchRequest
  ): Promise<{ transition: { from: string; to: string; hard_switch: boolean; reason: string } }> {
    return this.requestJson(`/v1/engrams/${encodeURIComponent(engramId)}/hard-switch`, {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  async runSleep(): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/sleep", { method: "POST" });
  }

  async admitForageBatch(candidates: ForageCandidate[]): Promise<ForageAdmissionReport> {
    const raw = await this.requestJson<unknown>("/v1/forage/admit", {
      method: "POST",
      body: JSON.stringify({ candidates }),
    });
    return ForageAdmissionReportSchema.parse(raw);
  }

  async registerPeer(endpoint: string): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/federation/peers", {
      method: "POST",
      body: JSON.stringify({ endpoint }),
    });
  }

  async getFederationConsent(): Promise<FederationPolicy> {
    const raw = await this.requestJson<unknown>("/v1/federation/consent");
    return FederationPolicySchema.parse(raw);
  }

  async setFederationConsent(opts: {
    mode?: FederationMode;
    allow_peer_recall?: boolean;
    allow_fl_updates?: boolean;
    allow_gossip?: boolean;
    allow_peer_discovery?: boolean;
    strip_query_metadata?: boolean;
    updated_by?: string;
  }): Promise<FederationPolicy> {
    const raw = await this.requestJson<unknown>("/v1/federation/consent", {
      method: "POST",
      body: JSON.stringify(opts),
    });
    return FederationPolicySchema.parse(raw);
  }

  async getEgressAudit(limit = 50): Promise<EgressAuditReport> {
    const raw = await this.requestJson<unknown>(`/v1/audit/egress?limit=${Math.max(1, Math.min(500, limit))}`);
    return EgressAuditReportSchema.parse(raw);
  }

  async runFlRound(): Promise<{
    round: number;
    participants: number;
    accepted_nodes: string[];
    rejected_outliers: string[];
    new_theta: number[];
  }> {
    return this.requestJson("/v1/federation/fl-round", { method: "POST" });
  }

  async listAntibodies(): Promise<Array<Record<string, unknown>>> {
    return this.requestJson("/v1/immune/antibodies");
  }

  async createVaccine(input: CreateVaccineInput): Promise<{
    vaccine: { vaccine_id: string; [key: string]: unknown };
    dry_run: { passed: boolean; benign_false_positives: number; reason: string };
    rules_added: number;
  }> {
    return this.requestJson("/v1/immune/vaccines", {
      method: "POST",
      body: JSON.stringify(input),
    });
  }

  async exportStix(vaccineId: string): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/immune/vaccines/${encodeURIComponent(vaccineId)}/stix`);
  }

  async exportOsv(vaccineId: string): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/immune/vaccines/${encodeURIComponent(vaccineId)}/osv`);
  }

  async exportMisp(vaccineId: string): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/immune/vaccines/${encodeURIComponent(vaccineId)}/misp`);
  }

  async pushTaxii(
    vaccineId: string,
    opts: {
      collection_objects_url: string;
      bearer_token?: string;
      username?: string;
      password?: string;
    }
  ): Promise<{ pushed: boolean; protocol: string; http_status: number; remote_response: string }> {
    return this.requestJson(`/v1/immune/vaccines/${encodeURIComponent(vaccineId)}/push/taxii`, {
      method: "POST",
      body: JSON.stringify(opts),
    });
  }

  async pushMisp(
    vaccineId: string,
    opts: { misp_base_url: string; api_key: string; distribution?: number }
  ): Promise<{ pushed: boolean; protocol: string; http_status: number; remote_response: string }> {
    return this.requestJson(`/v1/immune/vaccines/${encodeURIComponent(vaccineId)}/push/misp`, {
      method: "POST",
      body: JSON.stringify(opts),
    });
  }

  async revokeVaccine(
    vaccineId: string,
    reason: string
  ): Promise<{ revoked: boolean; rules_removed: number; revocation: Record<string, unknown> }> {
    return this.requestJson(`/v1/immune/vaccines/${encodeURIComponent(vaccineId)}/revoke`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
  }

  async trustPeer(nodeId: string, publicKeyHex: string): Promise<{ trusted: boolean; node_id: string }> {
    return this.requestJson("/v1/federation/trust-peer", {
      method: "POST",
      body: JSON.stringify({ node_id: nodeId, public_key_hex: publicKeyHex }),
    });
  }

  async mitosisSplit(): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/mitosis/split", { method: "POST" });
  }

  async getGraph(): Promise<{ nodes: Array<Record<string, unknown>>; edges: Array<Record<string, unknown>> }> {
    return this.requestJson("/v1/graph");
  }

  async importMemoryMd(markdown: string): Promise<{ imported: number }> {
    return this.requestJson("/v1/bridge/import-memory-md", {
      method: "POST",
      body: JSON.stringify({ markdown }),
    });
  }

  async exportMemoryMd(): Promise<string> {
    const resp = await fetch(`${this.baseUrl}/v1/bridge/export-memory-md`, {
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: this.authHeaders(),
    });
    if (!resp.ok) {
      const text = await resp.text().catch(() => resp.statusText);
      throw new HiveHttpError("GET", "/v1/bridge/export-memory-md", resp.status, resp.statusText, text);
    }
    return await resp.text();
  }

  async createBackup(includeKey = false): Promise<BackupCreateReport> {
    const raw = await this.requestJson<unknown>("/v1/admin/backup", {
      method: "POST",
      body: JSON.stringify({ include_key: includeKey }),
    });
    return BackupCreateReportSchema.parse(raw);
  }

  async listBackups(): Promise<BackupSummary[]> {
    const raw = await this.requestJson<unknown>("/v1/admin/backups");
    return BackupSummarySchema.array().parse(raw);
  }

  async verifyBackup(
    snapshotName: string,
    expectedPubkeyHex?: string
  ): Promise<BackupVerificationReport> {
    const raw = await this.requestJson<unknown>("/v1/admin/backup/verify", {
      method: "POST",
      body: JSON.stringify({
        snapshot_name: snapshotName,
        ...(expectedPubkeyHex ? { expected_pubkey_hex: expectedPubkeyHex } : {}),
      }),
    });
    return BackupVerificationReportSchema.parse(raw);
  }

  // =========================================================================
  // v2.0.0 Enterprise Control Plane (RBAC, Multi-Tenant, Audit, Fleet, Analytics, Marketplace, Metrics)
  // =========================================================================

  async whoami(): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/whoami");
  }

  async listTenants(): Promise<Array<Record<string, unknown>>> {
    return this.requestJson("/v1/enterprise/tenants");
  }

  async createTenant(tenantId: string, displayName: string): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/tenants", {
      method: "POST",
      body: JSON.stringify({ tenant_id: tenantId, display_name: displayName }),
    });
  }

  async listEnterpriseKeys(): Promise<Array<Record<string, unknown>>> {
    return this.requestJson("/v1/enterprise/keys");
  }

  async createEnterpriseKey(opts: {
    tenant_id?: string;
    role: "viewer" | "auditor" | "operator" | "tenant_admin" | "fleet_admin";
    label: string;
    ttl_secs?: number;
  }): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/keys", {
      method: "POST",
      body: JSON.stringify(opts),
    });
  }

  async revokeEnterpriseKey(keyId: string, reason?: string): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/enterprise/keys/${encodeURIComponent(keyId)}/revoke`, {
      method: "POST",
      body: JSON.stringify({ reason: reason ?? "sdk_key_revocation" }),
    });
  }

  async revokeEnterpriseToken(tokenId: string, reason?: string): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/tokens/revoke", {
      method: "POST",
      body: JSON.stringify({ token_id: tokenId, reason: reason ?? "sdk_token_revocation" }),
    });
  }

  async listEnterpriseAudit(opts?: {
    tenant_id?: string;
    limit?: number;
    offset?: number;
  }): Promise<Array<Record<string, unknown>>> {
    const params = new URLSearchParams();
    if (opts?.tenant_id) params.set("tenant_id", opts.tenant_id);
    if (typeof opts?.limit === "number") params.set("limit", String(opts.limit));
    if (typeof opts?.offset === "number") params.set("offset", String(opts.offset));
    const qs = params.toString();
    return this.requestJson(`/v1/enterprise/audit${qs ? `?${qs}` : ""}`);
  }

  async verifyEnterpriseAuditChain(): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/audit/verify");
  }

  async createAuditCheckpoint(): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/audit/checkpoint", { method: "POST" });
  }

  async listFleetNodes(limit = 200, offset = 0): Promise<Array<Record<string, unknown>>> {
    return this.requestJson(`/v1/enterprise/fleet/nodes?limit=${limit}&offset=${offset}`);
  }

  async enrollFleetNode(req: {
    node_id: string;
    tenant_id?: string;
    pubkey_hex: string;
    enrolled_at: number;
    enrollment_sig_hex: string;
  }): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/fleet/enroll", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  async fleetHeartbeat(req: {
    node_id: string;
    applied_policy_version?: string;
    applied_policy_sha256?: string;
    engram_count: number;
    timestamp?: number;
    heartbeat_sig_hex?: string;
  }): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/fleet/heartbeat", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  async publishFleetPolicy(req: {
    version: string;
    federation_mode: FederationMode;
    privacy_ceiling: PrivacyTier;
    require_peer_auth: boolean;
    max_ttl_days: number;
  }): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/fleet/policies", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  async applyFleetRollout(req: {
    rollout_id?: string;
    target_policy_version: string;
    stage: "canary" | "wave" | "full" | "rolled_back";
  }): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/fleet/rollouts", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  async getFleetDrift(staleAfterSecs = 120): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/enterprise/fleet/drift?stale_after_secs=${staleAfterSecs}`);
  }

  async revokeFleetNode(nodeId: string, reason?: string): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/enterprise/fleet/nodes/${encodeURIComponent(nodeId)}/revoke`, {
      method: "POST",
      body: JSON.stringify({ reason: reason ?? "fleet_admin_revocation" }),
    });
  }

  async getLearningAnalytics(opts?: {
    tenant_id?: string;
    k_min?: number;
  }): Promise<Record<string, unknown>> {
    const params = new URLSearchParams();
    if (opts?.tenant_id) params.set("tenant_id", opts.tenant_id);
    if (typeof opts?.k_min === "number") params.set("k_min", String(opts.k_min));
    const qs = params.toString();
    return this.requestJson(`/v1/enterprise/analytics/learning${qs ? `?${qs}` : ""}`);
  }

  async listMarketplace(): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/marketplace");
  }

  async installMarketplaceIntegration(opts: {
    integration_id?: string;
    manifest?: Record<string, unknown>;
    granted_scopes?: string[];
  }): Promise<Record<string, unknown>> {
    return this.requestJson("/v1/enterprise/marketplace/install", {
      method: "POST",
      body: JSON.stringify(opts),
    });
  }

  async uninstallMarketplaceIntegration(id: string): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/enterprise/marketplace/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  async revokeMarketplaceIntegration(id: string, reason?: string): Promise<Record<string, unknown>> {
    return this.requestJson(`/v1/enterprise/marketplace/${encodeURIComponent(id)}/revoke`, {
      method: "POST",
      body: JSON.stringify({ reason: reason ?? "security_revocation" }),
    });
  }

  async getPrometheusMetrics(): Promise<string> {
    const resp = await fetch(`${this.baseUrl}/metrics`, {
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: this.authHeaders(),
    });
    if (!resp.ok) {
      const body = await resp.text();
      throw new HiveHttpError("GET", "/metrics", resp.status, resp.statusText, body);
    }
    return await resp.text();
  }

  turboRecall(req: TurboRecallRequest): Promise<TurboRecallResponse> { return this.cortex.turboRecall(req); }
  graphSnapshot(query?: GraphSnapshotQuery): Promise<GraphSnapshotResponse> { return this.cortex.graphSnapshot(query); }
  graphLayout(req?: GraphLayoutRequest): Promise<GraphLayoutResponse> { return this.cortex.graphLayout(req); }
  vaultSync(req: VaultSyncRequest): Promise<VaultSyncResponse> { return this.cortex.vaultSync(req); }
  vaultCanvas(query: Omit<VaultCanvasQuery, "format"> & { format: "json" }): Promise<JsonCanvas>;
  vaultCanvas(query?: Omit<VaultCanvasQuery, "format"> & { format?: "envelope" }): Promise<VaultCanvasEnvelope>;
  vaultCanvas(query?: VaultCanvasQuery): Promise<VaultCanvasEnvelope | JsonCanvas> { return this.cortex.vaultCanvas(query as never); }
  importVaultCanvas(req: VaultCanvasImportRequest): Promise<VaultCanvasImportResponse> { return this.cortex.importVaultCanvas(req); }
  vaultBases(query: Omit<VaultBasesQuery, "format"> & { format: "yaml" }): Promise<string>;
  vaultBases(query?: Omit<VaultBasesQuery, "format"> & { format?: "envelope" }): Promise<VaultBasesEnvelope>;
  vaultBases(query?: VaultBasesQuery): Promise<VaultBasesEnvelope | string> { return this.cortex.vaultBases(query as never); }
  inboxList(query?: InboxListQuery): Promise<InboxListResponse> { return this.cortex.inboxList(query); }
  inboxDecide(id: string, req: InboxDecideRequest): Promise<InboxDecideResponse> { return this.cortex.inboxDecide(id, req); }
  serendipity(query?: SerendipityQuery): Promise<SerendipityResponse> { return this.cortex.serendipity(query); }
  discoverSerendipity(req?: SerendipityDiscoverRequest): Promise<SerendipityResponse> { return this.cortex.discoverSerendipity(req); }
  bloodStatus(): Promise<BloodStatusResponse> { return this.cortex.bloodStatus(); }
  selfImproveStatus(): Promise<SelfImproveStatusResponse> { return this.cortex.selfImproveStatus(); }
  selfImproveCycle(req?: SelfImproveCycleRequest): Promise<SelfImproveCycleResponse> { return this.cortex.selfImproveCycle(req); }
  ingestConversation(req: IngestConversationRequest): Promise<IngestConversationResponse> { return this.sota.ingestConversation(req); }
  coreMemoryList(): Promise<CoreMemoryListResponse> { return this.sota.coreMemoryList(); }
  coreMemoryGet(block: string): Promise<CoreMemoryBlock> { return this.sota.coreMemoryGet(block); }
  coreMemoryPut(block: string, req: CoreMemoryPutRequest): Promise<CoreMemoryBlock> { return this.sota.coreMemoryPut(block, req); }
  coreMemoryHistory(block: string): Promise<CoreMemoryHistoryResponse> { return this.sota.coreMemoryHistory(block); }
  contextPack(req: ContextPackRequest): Promise<ContextPackResponse> { return this.sota.contextPack(req); }
  preflightRoute(req: PreflightRouteRequest): Promise<PreflightRouteResponse> { return this.sota.preflightRoute(req); }
  preflightCheck(req: PreflightCheckRequest): Promise<PreflightCheckResponse> { return this.sota.preflightCheck(req); }
  preflightRecord(req: PreflightRecordRequest): Promise<PreflightRecordResponse> { return this.sota.preflightRecord(req); }
  preflightInventoryGet(): Promise<PreflightInventoryResponse> { return this.sota.preflightInventoryGet(); }
  preflightInventoryPut(req: PreflightInventoryPutRequest): Promise<PreflightInventoryResponse> { return this.sota.preflightInventoryPut(req); }
  selfImproveArchive(): Promise<SelfImproveArchiveResponse> { return this.sota.selfImproveArchive(); }
  selfImproveRestore(id: string): Promise<SelfImproveRestoreResponse> { return this.sota.selfImproveRestore(id); }
}
