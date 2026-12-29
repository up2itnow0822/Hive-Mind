import { z } from "zod";

export const MemoryKindSchema = z.enum([
  "episodic",
  "semantic",
  "procedural",
  "fact",
  "preference",
  "event",
  "insight",
  "task",
  "relationship",
]);
export type MemoryKind = z.infer<typeof MemoryKindSchema>;

export const MemoryTierSchema = z.enum([
  "archived",
  "temp",
  "short",
  "medium",
  "long",
  "perm",
]);
export type MemoryTier = z.infer<typeof MemoryTierSchema>;

export const PrivacyTierSchema = z.enum([
  "local_only",
  "abstract_only",
  "federated_skill",
]);
export type PrivacyTier = z.infer<typeof PrivacyTierSchema>;

export const SlaBudgetSchema = z.union([
  z.enum(["reflex", "standard", "deep"]),
  z.object({ custom_ms: z.number().int().positive() }),
]);
export type SlaBudget = z.infer<typeof SlaBudgetSchema>;

export const TlpMarkingSchema = z.enum([
  "TLP_CLEAR",
  "TLP_GREEN",
  "TLP_AMBER",
  "TLP_RED",
]);
export type TlpMarking = z.infer<typeof TlpMarkingSchema>;

export const SourceTypeSchema = z.enum([
  "manual",
  "file",
  "url",
  "conversation",
  "tool_output",
  "migration",
  "derived",
  "federated_peer",
  "unknown",
]);
export type SourceType = z.infer<typeof SourceTypeSchema>;

export const ProvenanceInputSchema = z.object({
  source_id: z.string().optional(),
  source_type: SourceTypeSchema.optional(),
  source_uri: z.string().nullable().optional(),
  revision: z.string().nullable().optional(),
  location: z.string().nullable().optional(),
  author_agent: z.string().optional(),
  derived_from_ids: z.array(z.string()).optional(),
  is_inferred: z.boolean().optional(),
});
export type ProvenanceInput = z.infer<typeof ProvenanceInputSchema>;

export const MemoryProvenanceSchema = z.object({
  source_id: z.string(),
  source_type: SourceTypeSchema,
  source_uri: z.string().nullable().optional(),
  content_digest: z.string(),
  revision: z.string().nullable().optional(),
  acquired_at: z.number(),
  location: z.string().nullable().optional(),
  author_agent: z.string(),
  derived_from_ids: z.array(z.string()).default([]),
  is_inferred: z.boolean().default(false),
  revoked: z.boolean().default(false),
  revoked_at: z.number().nullable().optional(),
  revoked_reason: z.string().nullable().optional(),
  verification_status: z.string().default("recorded_origin_unverified_truth"),
});
export type MemoryProvenance = z.infer<typeof MemoryProvenanceSchema>;

export const FeatureContributionSchema = z.object({
  name: z.string(),
  raw_value: z.number(),
  weight: z.number(),
  contribution: z.number(),
});

export const ScoreBreakdownSchema = z.object({
  contributions: z.array(FeatureContributionSchema),
  raw_logit: z.number(),
  final_bid_score: z.number(),
  relevance_gate: z.number(),
  explanation: z.string(),
});
export type ScoreBreakdown = z.infer<typeof ScoreBreakdownSchema>;

export const IngestRequestSchema = z.object({
  content: z.string().min(1),
  abstract_form: z.string().nullable().optional(),
  kind: MemoryKindSchema.default("fact"),
  tier: MemoryTierSchema.default("short"),
  privacy_tier: PrivacyTierSchema.default("local_only"),
  tags: z.array(z.string()).default([]),
  importance: z.number().int().min(1).max(10).default(5),
  source_peer: z.string().nullable().optional(),
  provenance: ProvenanceInputSchema.optional(),
  tenant_id: z.string().min(1).max(64).optional(),
});
export type IngestRequest = z.input<typeof IngestRequestSchema>;

export const RecallBidSchema = z.object({
  engram_id: z.string(),
  origin_node: z.string(),
  kind: MemoryKindSchema,
  tier: MemoryTierSchema,
  privacy_tier: PrivacyTierSchema,
  content: z.string(),
  redacted: z.boolean(),
  bid_score: z.number(),
  q_value: z.number(),
  semantic_sim: z.number(),
  hop_depth: z.number(),
  provenance_sig: z.string(),
  corroboration_count: z.number(),
  untrusted_envelope: z.boolean(),
  features: z.array(z.number()),
  provenance: MemoryProvenanceSchema.nullable().optional(),
  score_breakdown: ScoreBreakdownSchema.nullable().optional(),
});
export type RecallBid = z.infer<typeof RecallBidSchema>;

export const ContradictionAlertSchema = z.object({
  winning_engram_id: z.string(),
  conflicting_engram_id: z.string(),
  winning_origin: z.string(),
  conflicting_origin: z.string(),
  reason: z.string(),
});

export const FederationModeSchema = z.enum([
  "local_only",
  "explicit_opt_in",
  "mesh_enabled",
]);
export type FederationMode = z.infer<typeof FederationModeSchema>;

export const FederationPolicySchema = z.object({
  mode: FederationModeSchema,
  allow_peer_recall: z.boolean(),
  allow_fl_updates: z.boolean(),
  allow_gossip: z.boolean(),
  allow_peer_discovery: z.boolean().default(false),
  strip_query_metadata: z.boolean().default(true),
  updated_at: z.number(),
  updated_by: z.string(),
});
export type FederationPolicy = z.infer<typeof FederationPolicySchema>;

export const EgressLifetimeStatsSchema = z.object({
  total_events: z.number(),
  allowed_events: z.number(),
  blocked_events: z.number(),
  total_bytes_sent: z.number(),
  confirmed_bytes_sent: z.number().optional().default(0),
});
export type EgressLifetimeStats = z.infer<typeof EgressLifetimeStatsSchema>;

export const EgressAuditEntrySchema = z.object({
  id: z.string(),
  timestamp: z.number(),
  direction: z.string(),
  kind: z.string(),
  target_peer: z.string(),
  endpoint: z.string(),
  bytes_sent: z.number(),
  fields_sent: z.array(z.string()),
  payload_preview: z.string(),
  metadata_stripped: z.boolean(),
  allowed: z.boolean(),
  outcome: z.string().default("sent"),
  http_status: z.number().nullable().optional(),
  reason: z.string().nullable().optional(),
});
export type EgressAuditEntry = z.infer<typeof EgressAuditEntrySchema>;

export const EgressAuditReportSchema = z.object({
  federation_policy: FederationPolicySchema,
  durable_audit_store: z.boolean().optional(),
  audit_degraded: z.boolean().optional(),
  audit_write_failures: z.number().optional(),
  last_audit_error: z.string().nullable().optional(),
  count: z.number(),
  window_count: z.number().optional(),
  window_limit: z.number().optional(),
  truncated: z.boolean().optional(),
  blocked_count: z.number(),
  total_bytes_sent: z.number(),
  confirmed_bytes_sent: z.number().optional(),
  lifetime: EgressLifetimeStatsSchema.optional(),
  entries: z.array(EgressAuditEntrySchema),
});
export type EgressAuditReport = z.infer<typeof EgressAuditReportSchema>;

export const RecallCoalitionSchema = z.object({
  query_id: z.string(),
  winners: z.array(RecallBidSchema),
  contradictions: z.array(ContradictionAlertSchema),
  woken_local_actors: z.number(),
  peers_queried: z.number(),
  latency_ms: z.number(),
  index_strategy: z.string(),
  federation_blocked_reason: z.string().nullable().optional(),
});
export type RecallCoalition = z.infer<typeof RecallCoalitionSchema>;

export const ForageCandidateSchema = z.object({
  claim: z.string(),
  source_url: z.string(),
  source_domain: z.string(),
  quote_hash: z.string(),
  tags: z.array(z.string()),
  kind: MemoryKindSchema,
  yield_score: z.number().min(0).max(1),
});
export type ForageCandidate = z.infer<typeof ForageCandidateSchema>;

export const ForageAdmissionItemSchema = z.object({
  claim: z.string(),
  source_domain: z.string(),
  admitted: z.boolean(),
  engram_id: z.string().nullable(),
  assigned_tier: MemoryTierSchema.nullable(),
  corroborating_domains: z.number(),
  rejection_reason: z.string().nullable(),
  antibody_logged: z.boolean(),
});

export const ForageAdmissionReportSchema = z.object({
  submitted: z.number(),
  admitted: z.number(),
  quarantined_injections: z.number(),
  deduplicated: z.number(),
  items: z.array(ForageAdmissionItemSchema),
});
export type ForageAdmissionReport = z.infer<typeof ForageAdmissionReportSchema>;

export const NodeStatusSchema = z.object({
  node_id: z.string(),
  public_key_hex: z.string().optional(),
  total_engrams: z.number(),
  active_engrams: z.number(),
  tier_counts: z.record(z.number()),
  fl_round: z.number(),
  theta_fed: z.array(z.number()),
  telemetry: z.object({
    samples: z.number(),
    p50_latency_ms: z.number(),
    p95_latency_ms: z.number(),
    avg_woken_actors: z.number(),
    reconfig_count: z.number(),
    rollback_count: z.number(),
    current_profile: z.object({
      index_strategy: z.string(),
      k_wake: z.number(),
      max_hops: z.number(),
      wake_threshold: z.number(),
      peer_fanout: z.number(),
    }),
  }),
  antibody_count: z.number(),
  shunned_peers: z.array(z.string()),
  peer_reputation: z.record(z.number()),
  pending_fl_samples: z.number(),
  federation_policy: FederationPolicySchema.optional(),
  egress_event_count: z.number().optional(),
});
export type NodeStatus = z.infer<typeof NodeStatusSchema>;

export interface HardSwitchRequest {
  target: MemoryTier;
  lock: boolean;
  quarantine: boolean;
  reason: string;
}

export interface FeedbackInput {
  query_id: string;
  engram_id: string;
  origin_node: string;
  reward: number;
  session_id: string;
  co_recalled_ids?: string[];
  features?: number[];
  bid_score?: number;
}

export interface VaccineAttestation {
  node_id: string;
  public_key_hex: string;
  signature_hex: string;
}

export const BackupVerificationReportSchema = z.object({
  passed: z.boolean(),
  snapshot_dir: z.string(),
  backup_id: z.string(),
  node_id: z.string(),
  signer_pubkey_hex: z.string().optional(),
  signer_identity_anchored: z.boolean().optional(),
  signature_valid: z.boolean(),
  undeclared_artifacts_clean: z.boolean().optional(),
  db_sha256_valid: z.boolean(),
  key_sha256_valid: z.boolean(),
  sqlite_integrity_ok: z.boolean(),
  counts_match: z.boolean(),
  recall_probe_ok: z.boolean(),
  engram_count: z.number(),
  active_engram_count: z.number(),
  fl_round: z.number(),
  checks: z.array(z.string()),
  warnings: z.array(z.string()).optional(),
  errors: z.array(z.string()),
});
export type BackupVerificationReport = z.infer<typeof BackupVerificationReportSchema>;

export const BackupSummarySchema = z.object({
  snapshot_name: z.string(),
  snapshot_dir: z.string(),
  backup_id: z.string(),
  node_id: z.string(),
  created_at: z.number(),
  db_bytes: z.number(),
  engram_count: z.number(),
  active_engram_count: z.number(),
  fl_round: z.number(),
  includes_identity_key: z.boolean(),
});
export type BackupSummary = z.infer<typeof BackupSummarySchema>;

export const BackupCreateReportSchema = z.object({
  snapshot_name: z.string(),
  snapshot_dir: z.string(),
  manifest: z.record(z.unknown()),
  verification: BackupVerificationReportSchema,
});
export type BackupCreateReport = z.infer<typeof BackupCreateReportSchema>;

export interface CreateVaccineInput {
  title: string;
  summary: string;
  threat_category: string;
  pattern_regex: string;
  quick_fixes?: Array<Record<string, unknown>>;
  tlp?: TlpMarking;
  quorum_required?: number;
  peer_attestations?: VaccineAttestation[];
  request_peer_quorum?: boolean;
  malicious_samples?: string[];
  apply_if_passed?: boolean;
  human_approved_for_public_export?: boolean;
}

// ============================================================================
// v1.2.0 Commercial Release Types (P1.1 – P1.5)
// ============================================================================

export interface EngramQueryFilter {
  q?: string;
  tier?: string;
  privacy?: string;
  kind?: string;
  source_id?: string;
  author?: string;
  quarantined?: boolean;
  include_archived?: boolean;
  include_deleted?: boolean;
  sort_by?: string;
  limit?: number;
  offset?: number;
  tenant_id?: string;
}

export interface EngramSummary {
  id: string;
  node_id: string;
  kind: MemoryKind;
  tier: MemoryTier;
  tier_locked: boolean;
  privacy_tier: PrivacyTier;
  content: string;
  tags: string[];
  importance: number;
  q_value: number;
  access_count: number;
  corroboration_count: number;
  quarantined: boolean;
  is_active: boolean;
  deleted_at?: number | null;
  superseded_by?: string | null;
  created_at: number;
  last_activated_at: number;
  provenance: MemoryProvenance;
  edge_count: number;
}

export interface EngramListPage {
  total_matching: number;
  total_in_store: number;
  limit: number;
  offset: number;
  has_more: boolean;
  query_ms: number;
  items: EngramSummary[];
}

export interface EngramCorrectionRequest {
  content?: string;
  tags?: string[];
  importance?: number;
  kind?: MemoryKind;
  privacy_tier?: PrivacyTier;
  reason?: string;
  actor?: string;
}

export type ContradictionStatus = "open" | "superseded" | "merged" | "retained_both" | "deferred";
export type ContradictionAction = "supersede" | "merge" | "retain_both" | "defer" | "reverse";

export interface ResolveContradictionRequest {
  action: ContradictionAction;
  winning_engram_id?: string | null;
  merged_content?: string | null;
  note?: string | null;
  actor?: string | null;
}

export type MigrationFormat = "hive_portable_v1" | "claude_code" | "cursor_rules" | "mem0_jsonl";

export interface MigrationImportRequest {
  format: MigrationFormat;
  payload: string;
  dry_run?: boolean;
  max_privacy_tier?: PrivacyTier | null;
  resume_job_id?: string | null;
  resume_offset?: number | null;
  max_items_per_batch?: number | null;
  actor?: string | null;
}

export const GraphNodeStatusSchema = z.enum([
  "trusted",
  "provisional",
  "quarantined",
]);
export type GraphNodeStatus = z.infer<typeof GraphNodeStatusSchema>;

export const GraphEdgeTypeSchema = z.enum([
  "associates",
  "causes",
  "refines",
  "contradicts",
  "co_useful",
  "derived_from",
  "shortcut",
  "wikilink",
  "relates_to",
  "part_of",
]);
export type GraphEdgeType = z.infer<typeof GraphEdgeTypeSchema>;

export const GraphSnapshotQuerySchema = z.object({
  limit: z.number().int().min(1).max(10000).optional(),
  offset: z.number().int().min(0).optional(),
  tier: MemoryTierSchema.optional(),
  tag: z.string().min(1).optional(),
  as_of: z.number().int().optional(),
  include_quarantined: z.boolean().optional(),
  include_layout: z.boolean().optional(),
});
export type GraphSnapshotQuery = z.input<typeof GraphSnapshotQuerySchema>;

export const CortexGraphNodeSchema = z.object({
  id: z.string(),
  tenant_id: z.string().default("default"),
  title: z.string(),
  content_preview: z.string(),
  kind: MemoryKindSchema,
  tier: MemoryTierSchema,
  privacy_tier: PrivacyTierSchema,
  status: GraphNodeStatusSchema,
  q_value: z.number().finite(),
  importance: z.number().finite(),
  access_count: z.number().finite(),
  radius: z.number().finite(),
  tags: z.array(z.string()).default([]),
  cluster_id: z.number().int().default(0),
  pinned: z.boolean().default(false),
  quarantined: z.boolean().default(false),
  invalidated: z.boolean().default(false),
  created_at: z.number().finite(),
  updated_at: z.number().finite(),
  valid_from: z.number().finite().nullable().optional(),
  valid_until: z.number().finite().nullable().optional(),
  superseded_by: z.string().nullable().optional(),
  vault_path: z.string().nullable().optional(),
  x: z.number().finite().nullable().optional(),
  y: z.number().finite().nullable().optional(),
});
export type CortexGraphNode = z.infer<typeof CortexGraphNodeSchema>;

export const CortexGraphEdgeSchema = z.object({
  id: z.string(),
  source: z.string(),
  target: z.string(),
  edge_type: z.string(),
  weight: z.number().finite(),
  confirmed: z.boolean().default(true),
  invalidated: z.boolean().default(false),
  pheromone: z.number().finite().default(0),
});
export type CortexGraphEdge = z.infer<typeof CortexGraphEdgeSchema>;

export const CortexGraphClusterSchema = z.object({
  cluster_id: z.number().int(),
  label: z.string(),
  node_count: z.number().int().nonnegative(),
  centroid_x: z.number().finite(),
  centroid_y: z.number().finite(),
});
export type CortexGraphCluster = z.infer<typeof CortexGraphClusterSchema>;

export const GraphSnapshotResponseSchema = z.object({
  generated_at: z.string(),
  tenant_id: z.string(),
  as_of: z.number().int().nullable().optional(),
  total_nodes: z.number().int().nonnegative(),
  total_edges: z.number().int().nonnegative(),
  truncated: z.boolean(),
  engine: z.string(),
  nodes: z.array(CortexGraphNodeSchema),
  edges: z.array(CortexGraphEdgeSchema),
  clusters: z.array(CortexGraphClusterSchema).default([]),
});
export type GraphSnapshotResponse = z.infer<typeof GraphSnapshotResponseSchema>;

export const PinnedPositionSchema = z.object({
  x: z.number().finite(),
  y: z.number().finite(),
});
export type PinnedPosition = z.infer<typeof PinnedPositionSchema>;

export const GraphLayoutRequestSchema = z.object({
  node_ids: z.array(z.string()).optional(),
  iterations: z.number().int().min(1).max(500).optional(),
  theta: z.number().finite().min(0.1).max(2.0).optional(),
  charge_strength: z.number().finite().optional(),
  link_distance: z.number().finite().positive().optional(),
  link_strength: z.number().finite().min(0).max(2).optional(),
  velocity_decay: z.number().finite().min(0).max(1).optional(),
  alpha_decay: z.number().finite().min(0).max(1).optional(),
  alpha_min: z.number().finite().min(0).max(1).optional(),
  center_strength: z.number().finite().min(0).max(1).optional(),
  collide_radius_padding: z.number().finite().min(0).optional(),
  seed: z.number().int().optional(),
  pinned: z.record(PinnedPositionSchema).optional(),
  prefer_blood: z.boolean().optional(),
});
export type GraphLayoutRequest = z.input<typeof GraphLayoutRequestSchema>;

export const GraphLayoutPositionSchema = z.object({
  x: z.number().finite(),
  y: z.number().finite(),
  vx: z.number().finite().default(0),
  vy: z.number().finite().default(0),
  pinned: z.boolean().default(false),
});
export type GraphLayoutPosition = z.infer<typeof GraphLayoutPositionSchema>;

export const GraphLayoutBoundsSchema = z.object({
  min_x: z.number().finite(),
  max_x: z.number().finite(),
  min_y: z.number().finite(),
  max_y: z.number().finite(),
});

export const GraphLayoutResponseSchema = z.object({
  engine: z.string(),
  iterations_run: z.number().int().nonnegative(),
  final_alpha: z.number().finite(),
  elapsed_ms: z.number().finite().nonnegative(),
  node_count: z.number().int().nonnegative(),
  edge_count: z.number().int().nonnegative(),
  positions: z.record(GraphLayoutPositionSchema),
  bounds: GraphLayoutBoundsSchema,
});
export type GraphLayoutResponse = z.infer<typeof GraphLayoutResponseSchema>;

export const VaultSyncDirectionSchema = z.enum([
  "export",
  "import",
  "bidirectional",
]);
export type VaultSyncDirection = z.infer<typeof VaultSyncDirectionSchema>;

export const VaultSyncRequestSchema = z.object({
  vault_path: z.string().min(1),
  direction: VaultSyncDirectionSchema.default("bidirectional"),
  tenant_id: z.string().min(1).max(64).optional(),
  dry_run: z.boolean().optional(),
  emit_canvas: z.boolean().optional(),
  emit_bases: z.boolean().optional(),
  mirror_typed_edges_as_wikilinks: z.boolean().optional(),
  default_privacy_tier: PrivacyTierSchema.default("local_only"),
  preserve_foreign_frontmatter: z.boolean().optional(),
});
export type VaultSyncRequest = z.input<typeof VaultSyncRequestSchema>;

export const VaultSyncResponseSchema = z.object({
  direction: VaultSyncDirectionSchema,
  dry_run: z.boolean(),
  tenant_id: z.string(),
  vault_path: z.string(),
  imported_notes: z.number().int().nonnegative(),
  exported_notes: z.number().int().nonnegative(),
  updated_notes: z.number().int().nonnegative(),
  skipped_unchanged: z.number().int().nonnegative(),
  wikilinks_resolved: z.number().int().nonnegative(),
  wikilinks_unresolved: z.number().int().nonnegative(),
  edges_mirrored: z.number().int().nonnegative(),
  credentials_redacted: z.number().int().nonnegative(),
  canvas_written: z.string().nullable().optional(),
  bases_written: z.string().nullable().optional(),
  warnings: z.array(z.string()).default([]),
});
export type VaultSyncResponse = z.infer<typeof VaultSyncResponseSchema>;

export const CanvasGroupBySchema = z.enum(["tier", "cluster", "tag", "none"]);
export type CanvasGroupBy = z.infer<typeof CanvasGroupBySchema>;

export const CanvasNodeSchema = z.object({
  id: z.string().min(1),
  type: z.enum(["text", "file", "link", "group"]),
  x: z.number().finite(),
  y: z.number().finite(),
  width: z.number().finite().positive(),
  height: z.number().finite().positive(),
  color: z.string().optional(),
  text: z.string().optional(),
  file: z.string().optional(),
  subpath: z.string().optional(),
  url: z.string().optional(),
  label: z.string().optional(),
  background: z.string().optional(),
  backgroundStyle: z.string().optional(),
});
export type CanvasNode = z.infer<typeof CanvasNodeSchema>;

export const CanvasEdgeSchema = z.object({
  id: z.string().min(1),
  fromNode: z.string().min(1),
  fromSide: z.enum(["top", "right", "bottom", "left"]).optional(),
  fromEnd: z.enum(["none", "arrow"]).optional(),
  toNode: z.string().min(1),
  toSide: z.enum(["top", "right", "bottom", "left"]).optional(),
  toEnd: z.enum(["none", "arrow"]).optional(),
  color: z.string().optional(),
  label: z.string().optional(),
});
export type CanvasEdge = z.infer<typeof CanvasEdgeSchema>;

export const JsonCanvasSchema = z.object({
  nodes: z.array(CanvasNodeSchema).default([]),
  edges: z.array(CanvasEdgeSchema).default([]),
});
export type JsonCanvas = z.infer<typeof JsonCanvasSchema>;

export const VaultCanvasQuerySchema = z.object({
  group_by: CanvasGroupBySchema.optional(),
  limit: z.number().int().min(1).max(2000).optional(),
  include_edges: z.boolean().optional(),
  format: z.enum(["json", "envelope"]).optional(),
});
export type VaultCanvasQuery = z.input<typeof VaultCanvasQuerySchema>;

export const VaultCanvasEnvelopeSchema = z.object({
  spec: z.string(),
  tenant_id: z.string(),
  generated_at: z.string(),
  validation: z.object({
    valid: z.boolean(),
    node_count: z.number().int().nonnegative(),
    edge_count: z.number().int().nonnegative(),
    group_count: z.number().int().nonnegative(),
  }),
  canvas: JsonCanvasSchema,
});
export type VaultCanvasEnvelope = z.infer<typeof VaultCanvasEnvelopeSchema>;

export const VaultCanvasImportRequestSchema = z.object({
  canvas: JsonCanvasSchema,
  tenant_id: z.string().min(1).max(64).optional(),
  import_text_nodes: z.boolean().default(true),
  import_edges: z.boolean().default(true),
});
export type VaultCanvasImportRequest = z.input<typeof VaultCanvasImportRequestSchema>;

export const VaultCanvasImportResponseSchema = z.object({
  imported_nodes: z.number().int().nonnegative(),
  imported_edges: z.number().int().nonnegative(),
  engram_ids: z.array(z.string()).default([]),
});
export type VaultCanvasImportResponse = z.infer<typeof VaultCanvasImportResponseSchema>;

export const VaultBasesPresetSchema = z.enum([
  "all",
  "memory_table",
  "tier_kanban",
  "review_queue",
  "high_q",
]);
export type VaultBasesPreset = z.infer<typeof VaultBasesPresetSchema>;

export const VaultBasesQuerySchema = z.object({
  preset: VaultBasesPresetSchema.optional(),
  format: z.enum(["envelope", "yaml"]).optional(),
});
export type VaultBasesQuery = z.input<typeof VaultBasesQuerySchema>;

export const VaultBasesEnvelopeSchema = z.object({
  spec: z.string(),
  tenant_id: z.string(),
  generated_at: z.string(),
  filename: z.string(),
  views: z.array(z.string()),
  yaml: z.string(),
});
export type VaultBasesEnvelope = z.infer<typeof VaultBasesEnvelopeSchema>;

export const InboxCategorySchema = z.enum([
  "all",
  "discovery",
  "memory",
  "link",
  "contradiction",
]);
export type InboxCategory = z.infer<typeof InboxCategorySchema>;

export const InboxItemCategorySchema = z.enum([
  "discovery",
  "memory",
  "link",
  "contradiction",
]);
export type InboxItemCategory = z.infer<typeof InboxItemCategorySchema>;

export const InboxStatusSchema = z.enum([
  "pending",
  "accepted",
  "rejected",
  "snoozed",
  "all",
]);
export type InboxStatus = z.infer<typeof InboxStatusSchema>;

export const InboxItemStatusSchema = z.enum([
  "pending",
  "accepted",
  "rejected",
  "snoozed",
]);
export type InboxItemStatus = z.infer<typeof InboxItemStatusSchema>;

export const InboxActionSchema = z.enum([
  "approve",
  "promote",
  "reject",
  "dismiss",
  "snooze",
  "save",
]);
export type InboxAction = z.infer<typeof InboxActionSchema>;

export const InboxListQuerySchema = z.object({
  category: InboxCategorySchema.optional(),
  status: InboxStatusSchema.optional(),
  offset: z.number().int().min(0).optional(),
  limit: z.number().int().min(1).max(100).optional(),
});
export type InboxListQuery = z.input<typeof InboxListQuerySchema>;

export const InboxItemSchema = z.object({
  id: z.string(),
  tenant_id: z.string(),
  category: InboxItemCategorySchema,
  status: InboxItemStatusSchema,
  title: z.string(),
  summary: z.string(),
  confidence: z.number().finite(),
  created_at: z.number().finite(),
  updated_at: z.number().finite(),
  snoozed_until: z.number().finite().nullable().optional(),
  engram_ids: z.array(z.string()).default([]),
  allowed_actions: z.array(InboxActionSchema).default([]),
  evidence_sha256: z.string(),
  payload: z.record(z.unknown()).default({}),
});
export type InboxItem = z.infer<typeof InboxItemSchema>;

export const InboxListResponseSchema = z.object({
  tenant_id: z.string(),
  total: z.number().int().nonnegative(),
  unread: z.number().int().nonnegative(),
  offset: z.number().int().nonnegative(),
  limit: z.number().int().positive(),
  counts: z.object({
    discovery: z.number().int().nonnegative().default(0),
    memory: z.number().int().nonnegative().default(0),
    link: z.number().int().nonnegative().default(0),
    contradiction: z.number().int().nonnegative().default(0),
  }),
  items: z.array(InboxItemSchema),
});
export type InboxListResponse = z.infer<typeof InboxListResponseSchema>;

export const InboxDecideRequestSchema = z.object({
  action: InboxActionSchema,
  reason: z.string().optional(),
  snooze_seconds: z.number().int().min(60).max(2_592_000).optional(),
  target_tier: MemoryTierSchema.optional(),
});
export type InboxDecideRequest = z.input<typeof InboxDecideRequestSchema>;

export const InboxDecideResponseSchema = z.object({
  id: z.string(),
  action: InboxActionSchema,
  new_status: InboxItemStatusSchema,
  affected_engram_ids: z.array(z.string()).default([]),
  created_engram_id: z.string().nullable().optional(),
  decided_by: z.string(),
  decided_at: z.number().finite(),
});
export type InboxDecideResponse = z.infer<typeof InboxDecideResponseSchema>;

export const SerendipityModeSchema = z.enum([
  "all",
  "resurface",
  "unblock",
  "bridge",
]);
export type SerendipityMode = z.infer<typeof SerendipityModeSchema>;

export const SerendipityBridgeModeSchema = z.enum([
  "bridge",
  "unblock",
  "resurface",
]);
export type SerendipityBridgeMode = z.infer<typeof SerendipityBridgeModeSchema>;

export const SerendipityQuerySchema = z.object({
  mode: SerendipityModeSchema.optional(),
  limit: z.number().int().min(1).max(24).optional(),
  min_score: z.number().finite().min(0).max(1).optional(),
});
export type SerendipityQuery = z.input<typeof SerendipityQuerySchema>;

export const SerendipityDiscoverRequestSchema = z.object({
  anchor_ids: z.array(z.string()).max(4).optional(),
  limit: z.number().int().min(1).max(24).optional(),
  min_bridge_distance: z.number().int().min(1).optional(),
  enqueue_to_inbox: z.boolean().optional(),
  tenant_id: z.string().min(1).max(64).optional(),
});
export type SerendipityDiscoverRequest = z.input<typeof SerendipityDiscoverRequestSchema>;

export const SerendipityEvidenceSchema = z.object({
  engram_id: z.string(),
  quote: z.string(),
  content_sha256: z.string(),
  tier: MemoryTierSchema,
});
export type SerendipityEvidence = z.infer<typeof SerendipityEvidenceSchema>;

export const SerendipityBridgeSchema = z.object({
  id: z.string(),
  mode: SerendipityBridgeModeSchema,
  score: z.number().finite(),
  graph_distance: z.number().int().nonnegative(),
  source_cluster: z.number().int(),
  target_cluster: z.number().int(),
  shared_terms: z.array(z.string()).default([]),
  title: z.string(),
  summary: z.string(),
  why_now: z.string(),
  limitations: z.array(z.string()).default([]),
  evidence: z.array(SerendipityEvidenceSchema).default([]),
});
export type SerendipityBridge = z.infer<typeof SerendipityBridgeSchema>;

export const SerendipityResponseSchema = z.object({
  generated_at: z.string(),
  tenant_id: z.string(),
  engine: z.string(),
  enqueued_inbox_ids: z.array(z.string()).default([]),
  bridges: z.array(SerendipityBridgeSchema),
});
export type SerendipityResponse = z.infer<typeof SerendipityResponseSchema>;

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
