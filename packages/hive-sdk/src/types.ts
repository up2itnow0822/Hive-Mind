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
