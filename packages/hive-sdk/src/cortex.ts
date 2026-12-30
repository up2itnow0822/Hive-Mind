import { z } from "zod";
import { MemoryKindSchema, MemoryTierSchema, PrivacyTierSchema } from "./types.js";
import {
  GraphLayoutRequest,
  GraphLayoutRequestSchema,
  GraphLayoutResponse,
  GraphLayoutResponseSchema,
  GraphSnapshotQuery,
  GraphSnapshotQuerySchema,
  GraphSnapshotResponse,
  GraphSnapshotResponseSchema,
  InboxDecideRequest,
  InboxDecideRequestSchema,
  InboxDecideResponse,
  InboxDecideResponseSchema,
  InboxListQuery,
  InboxListQuerySchema,
  InboxListResponse,
  InboxListResponseSchema,
  JsonCanvas,
  JsonCanvasSchema,
  SerendipityDiscoverRequest,
  SerendipityDiscoverRequestSchema,
  SerendipityQuery,
  SerendipityQuerySchema,
  SerendipityResponse,
  SerendipityResponseSchema,
  VaultBasesEnvelope,
  VaultBasesEnvelopeSchema,
  VaultBasesQuery,
  VaultBasesQuerySchema,
  VaultCanvasEnvelope,
  VaultCanvasEnvelopeSchema,
  VaultCanvasImportRequest,
  VaultCanvasImportRequestSchema,
  VaultCanvasImportResponse,
  VaultCanvasImportResponseSchema,
  VaultCanvasQuery,
  VaultCanvasQuerySchema,
  VaultSyncRequest,
  VaultSyncRequestSchema,
  VaultSyncResponse,
  VaultSyncResponseSchema,
} from "./cortex-types.js";

export const RecallFusionModeSchema = z.enum(["rrf", "linear"]);
export type RecallFusionMode = z.infer<typeof RecallFusionModeSchema>;

export const TurboRecallWeightsSchema = z.object({
  vector: z.number().finite().min(0).optional(),
  bm25: z.number().finite().min(0).optional(),
  graph_ppr: z.number().finite().min(0).optional(),
  recency: z.number().finite().min(0).optional(),
  q_utility: z.number().finite().min(0).optional(),
});
export type TurboRecallWeights = z.infer<typeof TurboRecallWeightsSchema>;

export const TurboRecallRequestSchema = z.object({
  query_text: z.string().min(1),
  top_k: z.number().int().min(1).max(100).optional(),
  session_id: z.string().optional(),
  tags: z.array(z.string()).optional(),
  as_of: z.number().int().nullable().optional(),
  include_peers: z.boolean().default(false),
  fusion: RecallFusionModeSchema.optional(),
  rrf_k: z.number().int().min(1).max(1000).optional(),
  ppr_damping: z.number().finite().min(0).max(1).optional(),
  ppr_iterations: z.number().int().min(1).max(100).optional(),
  min_score: z.number().finite().min(0).optional(),
  prefer_blood: z.boolean().optional(),
  weights: TurboRecallWeightsSchema.optional(),
});
export type TurboRecallRequest = z.input<typeof TurboRecallRequestSchema>;

const TurboSignalFlagsSchema = z.object({
  vector: z.boolean(),
  bm25: z.boolean(),
  graph_ppr: z.boolean(),
  recency: z.boolean(),
  q_utility: z.boolean(),
});

const TurboSignalNumbersSchema = z.object({
  vector: z.number().finite(),
  bm25: z.number().finite(),
  graph_ppr: z.number().finite(),
  recency: z.number().finite(),
  q_utility: z.number().finite(),
});

export const TurboRecallHitSchema = z.object({
  engram_id: z.string(),
  kind: MemoryKindSchema,
  tier: MemoryTierSchema,
  privacy_tier: PrivacyTierSchema,
  content: z.string(),
  score: z.number().finite(),
  age_damp: z.number().finite().nullable().optional(),
  ranks: z.object({
    vector: z.number().int().positive().nullable().optional(),
    bm25: z.number().int().positive().nullable().optional(),
    graph_ppr: z.number().int().positive().nullable().optional(),
  }),
  breakdown: TurboSignalNumbersSchema,
  contributions: TurboSignalNumbersSchema,
  provenance: z.record(z.unknown()).default({}),
});
export type TurboRecallHit = z.infer<typeof TurboRecallHitSchema>;

export const TurboRecallResponseSchema = z.object({
  query_id: z.string(),
  tenant_id: z.string(),
  engine: z.string(),
  fusion: RecallFusionModeSchema,
  rrf_k: z.number().int().positive(),
  as_of: z.number().int().nullable().optional(),
  latency_ms: z.number().finite().nonnegative(),
  signals: z.object({
    availability: TurboSignalFlagsSchema,
    active_weights: TurboSignalNumbersSchema,
  }),
  candidates_evaluated: z.object({
    fts5_bm25: z.number().int().nonnegative(),
    hnsw_vector: z.number().int().nonnegative(),
    ppr_expanded: z.number().int().nonnegative(),
    union_total: z.number().int().nonnegative(),
  }),
  hits: z.array(TurboRecallHitSchema),
});
export type TurboRecallResponse = z.infer<typeof TurboRecallResponseSchema>;

export const BloodStatsSchema = z.object({
  requests: z.number().int().nonnegative(),
  ffi_calls: z.number().int().nonnegative().optional(),
  reranks: z.number().int().nonnegative(),
  batch_cosine_i8: z.number().int().nonnegative(),
  batch_hamming: z.number().int().nonnegative(),
  layouts: z.number().int().nonnegative(),
  fallback_calls: z.number().int().nonnegative().default(0),
  errors: z.number().int().nonnegative(),
  avg_latency_ms: z.number().finite().nonnegative().default(0),
  uptime_ms: z.number().int().nonnegative(),
  last_error: z.string().nullable().optional(),
});
export type BloodStats = z.infer<typeof BloodStatsSchema>;

export const BloodStatusResponseSchema = z.object({
  enabled: z.boolean(),
  active_backend: z.string(),
  ffi_version: z.number().int().nonnegative().nullable().optional(),
  ffi_calls: z.number().int().nonnegative().optional(),
  engine: z.string(),
  engine_version: z.string(),
  protocol: z.string(),
  blood_compiler_version: z.string(),
  accelerator_binary: z.string().nullable().optional(),
  accelerator_sha256: z.string().nullable().optional(),
  self_test_passed: z.boolean(),
  fallback_reason: z.string().nullable().optional(),
  capabilities: z.array(z.string()).default([]),
  stats: BloodStatsSchema,
});
export type BloodStatusResponse = z.infer<typeof BloodStatusResponseSchema>;

export const ReuseCandidateSchema = z.object({
  key: z.string(),
  count: z.number().int().nonnegative(),
  stage: z.string(),
  recommendation: z.string(),
});
export type ReuseCandidate = z.infer<typeof ReuseCandidateSchema>;

export const PsiPhaseResultSchema = z.object({
  phase: z.string(),
  status: z.string(),
  candidates_found: z.number().int().nonnegative(),
  quality_score: z.number().finite(),
  archived_count: z.number().int().nonnegative(),
  summary: z.string(),
});
export type PsiPhaseResult = z.infer<typeof PsiPhaseResultSchema>;

export const RsiReviewSchema = z.object({
  level: z.number().int().nonnegative(),
  status: z.string(),
  findings: z.array(z.string()).default([]),
  reuse_escalations: z.array(ReuseCandidateSchema).default([]),
});
export type RsiReview = z.infer<typeof RsiReviewSchema>;

export const SelfImproveCycleRecordSchema = z.record(z.unknown());

export const SelfImproveStatusResponseSchema = z.object({
  ok: z.boolean(),
  mode: z.string(),
  psi_enabled: z.boolean(),
  rsi_max_level: z.number().int().nonnegative(),
  go_required_gates: z.array(z.string()),
  cycles_total: z.number().int().nonnegative(),
  pending_proposals: z.number().int().nonnegative(),
  reuse_candidates: z.array(ReuseCandidateSchema).default([]),
  last_cycle: SelfImproveCycleRecordSchema.nullable().optional(),
  undo_archive_count: z.number().int().nonnegative(),
});
export type SelfImproveStatusResponse = z.infer<typeof SelfImproveStatusResponseSchema>;

export const SelfImproveCycleRequestSchema = z.object({
  run_psi: z.boolean().optional(),
  run_rsi: z.boolean().optional(),
  rsi_level: z.number().int().min(1).max(3).optional(),
  sandbox: z.boolean().optional(),
  action_kind: z.string().min(1).optional(),
  explicit_go: z.boolean().optional(),
  cost_cap_usd: z.number().finite().positive().optional(),
  observed_tasks: z.array(z.string()).optional(),
  note: z.string().optional(),
});
export type SelfImproveCycleRequest = z.input<typeof SelfImproveCycleRequestSchema>;

export const SelfImproveCycleResponseSchema = z.object({
  ok: z.boolean(),
  cycle: SelfImproveCycleRecordSchema,
  psi_phases: z.array(PsiPhaseResultSchema).default([]),
  rsi_review: RsiReviewSchema,
  blocked_reason: z.string().nullable().optional(),
});
export type SelfImproveCycleResponse = z.infer<typeof SelfImproveCycleResponseSchema>;

export interface CortexTransport {
  requestJson<T>(path: string, init?: RequestInit): Promise<T>;
  requestText(path: string): Promise<string>;
}

function buildQs(entries: Array<[string, string | number | boolean | undefined]>): string {
  const params = new URLSearchParams();
  for (const [k, v] of entries) {
    if (v !== undefined) params.set(k, String(v));
  }
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

export class CortexApi {
  constructor(private readonly tx: CortexTransport) {}

  async turboRecall(req: TurboRecallRequest): Promise<TurboRecallResponse> {
    const body = JSON.stringify(TurboRecallRequestSchema.parse(req));
    return TurboRecallResponseSchema.parse(
      await this.tx.requestJson("/v1/recall/turbo", { method: "POST", body })
    );
  }

  async graphSnapshot(query: GraphSnapshotQuery = {}): Promise<GraphSnapshotResponse> {
    const q = GraphSnapshotQuerySchema.parse(query);
    const qs = buildQs([
      ["limit", q.limit],
      ["offset", q.offset],
      ["tier", q.tier],
      ["tag", q.tag],
      ["as_of", q.as_of],
      ["include_quarantined", q.include_quarantined],
      ["include_layout", q.include_layout],
    ]);
    return GraphSnapshotResponseSchema.parse(await this.tx.requestJson(`/v1/graph/snapshot${qs}`));
  }

  async graphLayout(req: GraphLayoutRequest = {}): Promise<GraphLayoutResponse> {
    const body = JSON.stringify(GraphLayoutRequestSchema.parse(req));
    return GraphLayoutResponseSchema.parse(
      await this.tx.requestJson("/v1/graph/layout", { method: "POST", body })
    );
  }

  async vaultSync(req: VaultSyncRequest): Promise<VaultSyncResponse> {
    const body = JSON.stringify(VaultSyncRequestSchema.parse(req));
    return VaultSyncResponseSchema.parse(
      await this.tx.requestJson("/v1/vault/sync", { method: "POST", body })
    );
  }

  async vaultCanvas(query: Omit<VaultCanvasQuery, "format"> & { format: "json" }): Promise<JsonCanvas>;
  async vaultCanvas(query?: Omit<VaultCanvasQuery, "format"> & { format?: "envelope" }): Promise<VaultCanvasEnvelope>;
  async vaultCanvas(query: VaultCanvasQuery = {}): Promise<VaultCanvasEnvelope | JsonCanvas> {
    const q = VaultCanvasQuerySchema.parse(query);
    const qs = buildQs([
      ["group_by", q.group_by],
      ["limit", q.limit],
      ["include_edges", q.include_edges],
      ["format", q.format],
    ]);
    const raw = await this.tx.requestJson(`/v1/vault/canvas${qs}`);
    return q.format === "json" ? JsonCanvasSchema.parse(raw) : VaultCanvasEnvelopeSchema.parse(raw);
  }

  async importVaultCanvas(req: VaultCanvasImportRequest): Promise<VaultCanvasImportResponse> {
    const body = JSON.stringify(VaultCanvasImportRequestSchema.parse(req));
    return VaultCanvasImportResponseSchema.parse(
      await this.tx.requestJson("/v1/vault/canvas", { method: "POST", body })
    );
  }

  async vaultBases(query: Omit<VaultBasesQuery, "format"> & { format: "yaml" }): Promise<string>;
  async vaultBases(query?: Omit<VaultBasesQuery, "format"> & { format?: "envelope" }): Promise<VaultBasesEnvelope>;
  async vaultBases(query: VaultBasesQuery = {}): Promise<VaultBasesEnvelope | string> {
    const q = VaultBasesQuerySchema.parse(query);
    const qs = buildQs([
      ["preset", q.preset],
      ["format", q.format],
    ]);
    if (q.format === "yaml") return this.tx.requestText(`/v1/vault/bases${qs}`);
    return VaultBasesEnvelopeSchema.parse(await this.tx.requestJson(`/v1/vault/bases${qs}`));
  }

  async inboxList(query: InboxListQuery = {}): Promise<InboxListResponse> {
    const q = InboxListQuerySchema.parse(query);
    const qs = buildQs([
      ["category", q.category],
      ["status", q.status],
      ["offset", q.offset],
      ["limit", q.limit],
    ]);
    return InboxListResponseSchema.parse(await this.tx.requestJson(`/v1/inbox${qs}`));
  }

  async inboxDecide(id: string, req: InboxDecideRequest): Promise<InboxDecideResponse> {
    const body = JSON.stringify(InboxDecideRequestSchema.parse(req));
    return InboxDecideResponseSchema.parse(
      await this.tx.requestJson(`/v1/inbox/${encodeURIComponent(id)}/decide`, { method: "POST", body })
    );
  }

  async serendipity(query: SerendipityQuery = {}): Promise<SerendipityResponse> {
    const q = SerendipityQuerySchema.parse(query);
    const qs = buildQs([
      ["mode", q.mode],
      ["limit", q.limit],
      ["min_score", q.min_score],
    ]);
    return SerendipityResponseSchema.parse(await this.tx.requestJson(`/v1/serendipity${qs}`));
  }

  async discoverSerendipity(req: SerendipityDiscoverRequest = {}): Promise<SerendipityResponse> {
    const body = JSON.stringify(SerendipityDiscoverRequestSchema.parse(req));
    return SerendipityResponseSchema.parse(
      await this.tx.requestJson("/v1/serendipity", { method: "POST", body })
    );
  }

  async bloodStatus(): Promise<BloodStatusResponse> {
    return BloodStatusResponseSchema.parse(await this.tx.requestJson("/v1/blood/status"));
  }

  async selfImproveStatus(): Promise<SelfImproveStatusResponse> {
    return SelfImproveStatusResponseSchema.parse(
      await this.tx.requestJson("/v1/self-improve/status")
    );
  }

  async selfImproveCycle(req: SelfImproveCycleRequest = {}): Promise<SelfImproveCycleResponse> {
    const body = JSON.stringify(SelfImproveCycleRequestSchema.parse(req));
    return SelfImproveCycleResponseSchema.parse(
      await this.tx.requestJson("/v1/self-improve/cycle", { method: "POST", body })
    );
  }
}
