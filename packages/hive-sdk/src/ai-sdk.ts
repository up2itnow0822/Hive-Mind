import { z } from "zod";
import { HiveClient } from "./client.js";
import { RecallFusionModeSchema } from "./cortex.js";
import {
  ContextPackResponse,
  ConversationExtractorModeSchema,
  ConversationTurnSchema,
  CoreMemoryBlock,
  IngestConversationResponse,
  PreflightCheckResponse,
} from "./sota-types.js";
import { PrivacyTierSchema } from "./types.js";

export interface VercelAiTool<TParams extends z.ZodTypeAny, TResult> {
  description: string;
  parameters: TParams;
  execute: (args: z.infer<TParams>) => Promise<TResult>;
}

export interface HiveAiSdkOptions {
  sessionId?: string;
  defaultTokenBudget?: number;
  includeCoreBlocks?: string[];
  includePreflight?: boolean;
  asOf?: number | null;
}

export interface HiveSystemContext {
  systemPrompt: string;
  tokensUsed: number;
  tokenBudget: number;
  sections: ContextPackResponse["sections"];
  includedEngramIds: string[];
  omittedEngramIds: string[];
}

export const HiveContextPackToolParams = z.object({
  query_text: z.string().min(1),
  token_budget: z.number().int().positive().optional(),
  include_core_blocks: z.array(z.string()).optional(),
  include_preflight: z.boolean().optional(),
  as_of: z.number().int().nullable().optional(),
  top_k: z.number().int().min(1).max(100).optional(),
});

export const HiveTurboRecallToolParams = z.object({
  query_text: z.string().min(1),
  top_k: z.number().int().min(1).max(100).optional(),
  tags: z.array(z.string()).optional(),
  as_of: z.number().int().nullable().optional(),
  include_peers: z.boolean().default(false),
  fusion: RecallFusionModeSchema.optional(),
});

export const HiveIngestConversationToolParams = z.object({
  session_id: z.string().min(1).optional(),
  turns: z.array(ConversationTurnSchema).min(1),
  extractor: ConversationExtractorModeSchema.default("auto"),
  privacy_tier: PrivacyTierSchema.default("local_only"),
  dry_run: z.boolean().optional(),
});

export const HivePreflightCheckToolParams = z.object({
  session_id: z.string().min(1).optional(),
  tool_name: z.string().min(1),
  arguments: z.record(z.unknown()).default({}),
  user_message: z.string().optional(),
  explicit_go_token: z.string().nullable().optional(),
  cost_cap_usd: z.number().finite().positive().nullable().optional(),
});

export const HiveCoreMemoryGetToolParams = z.object({
  block: z.string().min(1).max(48),
});

export function createHiveMemoryTools(
  client: HiveClient,
  opts: HiveAiSdkOptions = {}
): {
  hive_context_pack: VercelAiTool<typeof HiveContextPackToolParams, ContextPackResponse>;
  hive_turbo_recall: VercelAiTool<typeof HiveTurboRecallToolParams, Awaited<ReturnType<HiveClient["turboRecall"]>>>;
  hive_ingest_conversation: VercelAiTool<typeof HiveIngestConversationToolParams, IngestConversationResponse>;
  hive_preflight_check: VercelAiTool<typeof HivePreflightCheckToolParams, PreflightCheckResponse>;
  hive_core_memory_get: VercelAiTool<typeof HiveCoreMemoryGetToolParams, CoreMemoryBlock>;
} {
  const defaultSession = opts.sessionId ?? "ai-sdk-session";
  const defaultBudget = opts.defaultTokenBudget ?? 4000;

  return {
    hive_context_pack: {
      description:
        "Compile a token-budgeted context block combining Preflight guidance, Core Memory Blocks, and deduplicated Turbo Recall memories.",
      parameters: HiveContextPackToolParams,
      execute: (args) => {
        const parsed = HiveContextPackToolParams.parse(args);
        return client.contextPack({
          query_text: parsed.query_text,
          session_id: defaultSession,
          token_budget: parsed.token_budget ?? defaultBudget,
          include_core_blocks: parsed.include_core_blocks ?? opts.includeCoreBlocks,
          include_preflight: parsed.include_preflight ?? opts.includePreflight ?? true,
          as_of: parsed.as_of ?? opts.asOf ?? null,
          top_k: parsed.top_k,
        });
      },
    },
    hive_turbo_recall: {
      description:
        "Run local-first hybrid Turbo Recall (BM25+ + HNSW/Int8 Vector + Multi-Hop PPR + Blood FFI) with bi-temporal as_of filtering.",
      parameters: HiveTurboRecallToolParams,
      execute: (args) => {
        const parsed = HiveTurboRecallToolParams.parse(args);
        return client.turboRecall({
          query_text: parsed.query_text,
          session_id: defaultSession,
          top_k: parsed.top_k,
          tags: parsed.tags,
          as_of: parsed.as_of ?? opts.asOf ?? null,
          include_peers: parsed.include_peers,
          fusion: parsed.fusion,
        });
      },
    },
    hive_ingest_conversation: {
      description:
        "Extract atomic facts, entities, and temporal transitions from conversation turns via ADD/UPDATE/SUPERSEDE/NOOP reconciliation (local_only by default).",
      parameters: HiveIngestConversationToolParams,
      execute: (args) => {
        const parsed = HiveIngestConversationToolParams.parse(args);
        return client.ingestConversation({
          session_id: parsed.session_id ?? defaultSession,
          turns: parsed.turns,
          extractor: parsed.extractor,
          privacy_tier: parsed.privacy_tier,
          dry_run: parsed.dry_run,
        });
      },
    },
    hive_preflight_check: {
      description:
        "Check a planned tool call against the hardened HIVE MIND Preflight gate before execution; returns denial details when blocked.",
      parameters: HivePreflightCheckToolParams,
      execute: (args) => {
        const parsed = HivePreflightCheckToolParams.parse(args);
        return client.preflightCheck({
          session_id: parsed.session_id ?? defaultSession,
          tool_name: parsed.tool_name,
          arguments: parsed.arguments,
          user_message: parsed.user_message,
          explicit_go_token: parsed.explicit_go_token,
          cost_cap_usd: parsed.cost_cap_usd,
        });
      },
    },
    hive_core_memory_get: {
      description: "Read a versioned mutable Core Memory Block (e.g., persona, user_profile, active_project, operating_rules).",
      parameters: HiveCoreMemoryGetToolParams,
      execute: (args) => {
        const parsed = HiveCoreMemoryGetToolParams.parse(args);
        return client.coreMemoryGet(parsed.block);
      },
    },
  };
}

export async function prepareHiveSystemContext(
  client: HiveClient,
  query: string,
  opts: HiveAiSdkOptions & { topK?: number } = {}
): Promise<HiveSystemContext> {
  const packed = await client.contextPack({
    query_text: query,
    session_id: opts.sessionId ?? "ai-sdk-session",
    token_budget: opts.defaultTokenBudget ?? 4000,
    include_core_blocks: opts.includeCoreBlocks,
    include_preflight: opts.includePreflight ?? true,
    as_of: opts.asOf ?? null,
    top_k: opts.topK,
  });
  return {
    systemPrompt: packed.compiled_prompt,
    tokensUsed: packed.tokens_used,
    tokenBudget: packed.token_budget,
    sections: packed.sections,
    includedEngramIds: packed.included_engram_ids,
    omittedEngramIds: packed.omitted_engram_ids,
  };
}
