import { z } from "zod";
import { MemoryKindSchema, PrivacyTierSchema } from "./types.js";

export const ConversationRoleSchema = z.enum(["user", "assistant", "system", "tool"]);
export type ConversationRole = z.infer<typeof ConversationRoleSchema>;

export const ConversationTurnSchema = z.object({
  role: ConversationRoleSchema,
  content: z.string().min(1),
  timestamp: z.number().int().optional(),
});
export type ConversationTurn = z.infer<typeof ConversationTurnSchema>;

export const ConversationExtractorModeSchema = z.enum(["deterministic", "ollama", "auto"]);
export type ConversationExtractorMode = z.infer<typeof ConversationExtractorModeSchema>;

export const IngestConversationRequestSchema = z.object({
  session_id: z.string().min(1),
  tenant_id: z.string().min(1).max(64).optional(),
  turns: z.array(ConversationTurnSchema).min(1),
  extractor: ConversationExtractorModeSchema.default("auto"),
  privacy_tier: PrivacyTierSchema.default("local_only"),
  dry_run: z.boolean().optional(),
});
export type IngestConversationRequest = z.input<typeof IngestConversationRequestSchema>;

export const ConversationActionOpSchema = z.enum(["ADD", "UPDATE", "SUPERSEDE", "NOOP"]);
export type ConversationActionOp = z.infer<typeof ConversationActionOpSchema>;

export const ConversationActionSchema = z.object({
  op: ConversationActionOpSchema,
  engram_id: z.string().nullable().optional(),
  superseded_engram_id: z.string().nullable().optional(),
  kind: MemoryKindSchema.optional(),
  valid_from: z.number().int().nullable().optional(),
  content_preview: z.string(),
  reason: z.string(),
});
export type ConversationAction = z.infer<typeof ConversationActionSchema>;

export const IngestConversationResponseSchema = z.object({
  session_id: z.string(),
  tenant_id: z.string(),
  extractor_used: z.string(),
  dry_run: z.boolean(),
  actions: z.array(ConversationActionSchema).default([]),
  counts: z.object({
    add: z.number().int().nonnegative().default(0),
    update: z.number().int().nonnegative().default(0),
    supersede: z.number().int().nonnegative().default(0),
    noop: z.number().int().nonnegative().default(0),
    quarantined: z.number().int().nonnegative().default(0),
  }),
});
export type IngestConversationResponse = z.infer<typeof IngestConversationResponseSchema>;

export const CoreMemoryBlockSchema = z.object({
  tenant_id: z.string().default("default"),
  block: z.string().min(1).max(48),
  content: z.string(),
  max_chars: z.number().int().positive(),
  version: z.number().int().nonnegative(),
  read_only: z.boolean().default(false),
  updated_by: z.string(),
  updated_at: z.number().finite(),
  content_sha256: z.string(),
});
export type CoreMemoryBlock = z.infer<typeof CoreMemoryBlockSchema>;

export const CoreMemoryListResponseSchema = z.union([
  z.array(CoreMemoryBlockSchema),
  z.object({
    tenant_id: z.string().optional(),
    blocks: z.array(CoreMemoryBlockSchema),
  }),
]);
export type CoreMemoryListResponse = z.infer<typeof CoreMemoryListResponseSchema>;

export const CoreMemoryPutRequestSchema = z.object({
  content: z.string(),
  max_chars: z.number().int().positive().optional(),
  reason: z.string().optional(),
  expected_version: z.number().int().nonnegative().optional(),
});
export type CoreMemoryPutRequest = z.input<typeof CoreMemoryPutRequestSchema>;

export const CoreMemoryHistoryEntrySchema = z.object({
  version: z.number().int().nonnegative(),
  content: z.string(),
  content_sha256: z.string(),
  updated_by: z.string(),
  updated_at: z.number().finite(),
  reason: z.string(),
});
export type CoreMemoryHistoryEntry = z.infer<typeof CoreMemoryHistoryEntrySchema>;

export const CoreMemoryHistoryResponseSchema = z.union([
  z.array(CoreMemoryHistoryEntrySchema),
  z.object({
    tenant_id: z.string().optional(),
    block: z.string().optional(),
    history: z.array(CoreMemoryHistoryEntrySchema),
  }),
]);
export type CoreMemoryHistoryResponse = z.infer<typeof CoreMemoryHistoryResponseSchema>;

export const ContextPackRequestSchema = z.object({
  query_text: z.string().min(1),
  session_id: z.string().optional(),
  token_budget: z.number().int().positive().default(4000),
  include_core_blocks: z.array(z.string()).optional(),
  include_preflight: z.boolean().default(true),
  include_recent_turns: z.number().int().nonnegative().optional(),
  as_of: z.number().int().nullable().optional(),
  top_k: z.number().int().min(1).max(100).optional(),
});
export type ContextPackRequest = z.input<typeof ContextPackRequestSchema>;

export const ContextPackResponseSchema = z.object({
  tenant_id: z.string(),
  token_budget: z.number().int().positive(),
  tokens_used: z.number().int().nonnegative(),
  sections: z.object({
    preflight_tokens: z.number().int().nonnegative().default(0),
    core_memory_tokens: z.number().int().nonnegative().default(0),
    recalled_tokens: z.number().int().nonnegative().default(0),
  }),
  included_engram_ids: z.array(z.string()).default([]),
  omitted_engram_ids: z.array(z.string()).default([]),
  compiled_prompt: z.string(),
});
export type ContextPackResponse = z.infer<typeof ContextPackResponseSchema>;

export const PreflightRouteRequestSchema = z.object({
  session_id: z.string().min(1),
  message: z.string().min(1),
  budget: z.number().int().positive().optional(),
});
export type PreflightRouteRequest = z.input<typeof PreflightRouteRequestSchema>;

export const PreflightPickSchema = z.object({
  id: z.string(),
  kind: z.string(),
  line: z.string(),
  why: z.string(),
});
export type PreflightPick = z.infer<typeof PreflightPickSchema>;

export const PreflightRouteResponseSchema = z.object({
  session_id: z.string(),
  turn_sha256: z.string(),
  engine: z.string(),
  elapsed_ms: z.number().finite().nonnegative(),
  picks: z.array(PreflightPickSchema).default([]),
  rules: z.array(z.unknown()).default([]),
  block: z.string(),
});
export type PreflightRouteResponse = z.infer<typeof PreflightRouteResponseSchema>;

export const PreflightCheckRequestSchema = z.object({
  session_id: z.string().min(1),
  tool_name: z.string().min(1),
  arguments: z.record(z.unknown()).default({}),
  user_message: z.string().optional(),
  prior_calls: z.array(z.unknown()).optional(),
  explicit_go_token: z.string().nullable().optional(),
  cost_cap_usd: z.number().finite().positive().nullable().optional(),
});
export type PreflightCheckRequest = z.input<typeof PreflightCheckRequestSchema>;

export const PreflightReuseAssetSchema = z.object({
  id: z.string(),
  name: z.string(),
  desc: z.string(),
  key_ref: z.string().default(""),
});

export const PreflightCheckResponseSchema = z.object({
  allowed: z.boolean(),
  fail_closed: z.boolean().default(true),
  rule_id: z.string().nullable().optional(),
  reuse_asset: PreflightReuseAssetSchema.nullable().optional(),
  message: z.string(),
});
export type PreflightCheckResponse = z.infer<typeof PreflightCheckResponseSchema>;

export const PreflightRecordRequestSchema = z.object({
  session_id: z.string().min(1),
  tool_name: z.string().min(1),
  arguments: z.record(z.unknown()).default({}),
  tool_response: z.unknown().default({}),
  kind: z.string().min(1),
  name: z.string().min(1),
  service: z.string().min(1),
  desc: z.string().default(""),
  key_ref: z.string().default(""),
});
export type PreflightRecordRequest = z.input<typeof PreflightRecordRequestSchema>;

export const PreflightRecordResponseSchema = z.object({
  status: z.string(),
  asset: z.record(z.unknown()).nullable().optional(),
  inbox_item_id: z.string().nullable().optional(),
});
export type PreflightRecordResponse = z.infer<typeof PreflightRecordResponseSchema>;

export const PreflightInventoryResponseSchema = z.object({
  tenant_id: z.string().optional(),
  assets: z.array(z.record(z.unknown())).default([]),
  rules: z.array(z.record(z.unknown())).default([]),
});
export type PreflightInventoryResponse = z.infer<typeof PreflightInventoryResponseSchema>;

export const PreflightInventoryPutRequestSchema = z.object({
  assets: z.array(z.record(z.unknown())).optional(),
  rules: z.array(z.record(z.unknown())).optional(),
  yaml: z.string().optional(),
});
export type PreflightInventoryPutRequest = z.input<typeof PreflightInventoryPutRequestSchema>;

export const SelfImproveArchiveItemSchema = z.object({
  id: z.string(),
  cycle_id: z.string(),
  target_kind: z.string(),
  target_key: z.string(),
  content_sha256: z.string(),
  reason: z.string(),
  created_at: z.number().finite(),
  restored_at: z.number().finite().nullable().optional(),
});
export type SelfImproveArchiveItem = z.infer<typeof SelfImproveArchiveItemSchema>;

export const SelfImproveArchiveResponseSchema = z.object({
  tenant_id: z.string().default("default"),
  count: z.number().int().nonnegative(),
  archives: z.array(SelfImproveArchiveItemSchema).default([]),
});
export type SelfImproveArchiveResponse = z.infer<typeof SelfImproveArchiveResponseSchema>;

export const SelfImproveRestoreResponseSchema = z.object({
  ok: z.boolean(),
  id: z.string(),
  target_kind: z.string(),
  target_key: z.string(),
  restored_at: z.number().finite(),
});
export type SelfImproveRestoreResponse = z.infer<typeof SelfImproveRestoreResponseSchema>;
