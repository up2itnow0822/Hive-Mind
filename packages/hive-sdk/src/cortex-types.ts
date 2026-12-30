import { z } from "zod";
import { MemoryKindSchema, MemoryTierSchema, PrivacyTierSchema } from "./types.js";

export const GraphNodeStatusSchema = z.enum(["trusted", "provisional", "quarantined"]);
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
  recorded_at: z.number().finite().nullable().optional(),
  invalidated_at: z.number().finite().nullable().optional(),
  valid_from: z.number().finite().nullable().optional(),
  valid_to: z.number().finite().nullable().optional(),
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

export const PinnedPositionSchema = z.object({ x: z.number().finite(), y: z.number().finite() });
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

export const GraphLayoutResponseSchema = z.object({
  engine: z.string(),
  iterations_run: z.number().int().nonnegative(),
  final_alpha: z.number().finite(),
  elapsed_ms: z.number().finite().nonnegative(),
  node_count: z.number().int().nonnegative(),
  edge_count: z.number().int().nonnegative(),
  positions: z.record(GraphLayoutPositionSchema),
  bounds: z.object({
    min_x: z.number().finite(),
    max_x: z.number().finite(),
    min_y: z.number().finite(),
    max_y: z.number().finite(),
  }),
});
export type GraphLayoutResponse = z.infer<typeof GraphLayoutResponseSchema>;

export const VaultSyncDirectionSchema = z.enum(["export", "import", "bidirectional"]);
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

export const InboxCategorySchema = z.enum(["all", "discovery", "memory", "link", "contradiction"]);
export type InboxCategory = z.infer<typeof InboxCategorySchema>;

export const InboxItemCategorySchema = z.enum(["discovery", "memory", "link", "contradiction"]);
export type InboxItemCategory = z.infer<typeof InboxItemCategorySchema>;

export const InboxStatusSchema = z.enum(["pending", "accepted", "rejected", "snoozed", "all"]);
export type InboxStatus = z.infer<typeof InboxStatusSchema>;

export const InboxItemStatusSchema = z.enum(["pending", "accepted", "rejected", "snoozed"]);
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

export const SerendipityModeSchema = z.enum(["all", "resurface", "unblock", "bridge"]);
export type SerendipityMode = z.infer<typeof SerendipityModeSchema>;

export const SerendipityBridgeModeSchema = z.enum(["bridge", "unblock", "resurface"]);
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
