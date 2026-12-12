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

export const IngestRequestSchema = z.object({
  content: z.string().min(1),
  abstract_form: z.string().nullable().optional(),
  kind: MemoryKindSchema.default("fact"),
  tier: MemoryTierSchema.default("short"),
  privacy_tier: PrivacyTierSchema.default("local_only"),
  tags: z.array(z.string()).default([]),
  importance: z.number().int().min(1).max(10).default(5),
  source_peer: z.string().nullable().optional(),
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
});
export type RecallBid = z.infer<typeof RecallBidSchema>;

export const ContradictionAlertSchema = z.object({
  winning_engram_id: z.string(),
  conflicting_engram_id: z.string(),
  winning_origin: z.string(),
  conflicting_origin: z.string(),
  reason: z.string(),
});

export const RecallCoalitionSchema = z.object({
  query_id: z.string(),
  winners: z.array(RecallBidSchema),
  contradictions: z.array(ContradictionAlertSchema),
  woken_local_actors: z.number(),
  peers_queried: z.number(),
  latency_ms: z.number(),
  index_strategy: z.string(),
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
