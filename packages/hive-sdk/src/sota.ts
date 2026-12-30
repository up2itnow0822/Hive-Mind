import { CortexTransport } from "./cortex.js";
import {
  ContextPackRequest,
  ContextPackRequestSchema,
  ContextPackResponse,
  ContextPackResponseSchema,
  CoreMemoryBlock,
  CoreMemoryBlockSchema,
  CoreMemoryHistoryResponse,
  CoreMemoryHistoryResponseSchema,
  CoreMemoryListResponse,
  CoreMemoryListResponseSchema,
  CoreMemoryPutRequest,
  CoreMemoryPutRequestSchema,
  IngestConversationRequest,
  IngestConversationRequestSchema,
  IngestConversationResponse,
  IngestConversationResponseSchema,
  PreflightCheckRequest,
  PreflightCheckRequestSchema,
  PreflightCheckResponse,
  PreflightCheckResponseSchema,
  PreflightInventoryPutRequest,
  PreflightInventoryPutRequestSchema,
  PreflightInventoryResponse,
  PreflightInventoryResponseSchema,
  PreflightRecordRequest,
  PreflightRecordRequestSchema,
  PreflightRecordResponse,
  PreflightRecordResponseSchema,
  PreflightRouteRequest,
  PreflightRouteRequestSchema,
  PreflightRouteResponse,
  PreflightRouteResponseSchema,
  SelfImproveArchiveResponse,
  SelfImproveArchiveResponseSchema,
  SelfImproveRestoreResponse,
  SelfImproveRestoreResponseSchema,
} from "./sota-types.js";

export class SotaApi {
  constructor(private readonly tx: CortexTransport) {}

  async ingestConversation(req: IngestConversationRequest): Promise<IngestConversationResponse> {
    const body = JSON.stringify(IngestConversationRequestSchema.parse(req));
    return IngestConversationResponseSchema.parse(
      await this.tx.requestJson("/v1/ingest/conversation", { method: "POST", body })
    );
  }

  async coreMemoryList(): Promise<CoreMemoryListResponse> {
    return CoreMemoryListResponseSchema.parse(await this.tx.requestJson("/v1/core-memory"));
  }

  async coreMemoryGet(block: string): Promise<CoreMemoryBlock> {
    return CoreMemoryBlockSchema.parse(
      await this.tx.requestJson(`/v1/core-memory/${encodeURIComponent(block)}`)
    );
  }

  async coreMemoryPut(block: string, req: CoreMemoryPutRequest): Promise<CoreMemoryBlock> {
    const body = JSON.stringify(CoreMemoryPutRequestSchema.parse(req));
    return CoreMemoryBlockSchema.parse(
      await this.tx.requestJson(`/v1/core-memory/${encodeURIComponent(block)}`, {
        method: "PUT",
        body,
      })
    );
  }

  async coreMemoryHistory(block: string): Promise<CoreMemoryHistoryResponse> {
    return CoreMemoryHistoryResponseSchema.parse(
      await this.tx.requestJson(`/v1/core-memory/${encodeURIComponent(block)}/history`)
    );
  }

  async contextPack(req: ContextPackRequest): Promise<ContextPackResponse> {
    const body = JSON.stringify(ContextPackRequestSchema.parse(req));
    return ContextPackResponseSchema.parse(
      await this.tx.requestJson("/v1/context/pack", { method: "POST", body })
    );
  }

  async preflightRoute(req: PreflightRouteRequest): Promise<PreflightRouteResponse> {
    const body = JSON.stringify(PreflightRouteRequestSchema.parse(req));
    return PreflightRouteResponseSchema.parse(
      await this.tx.requestJson("/v1/preflight/route", { method: "POST", body })
    );
  }

  async preflightCheck(req: PreflightCheckRequest): Promise<PreflightCheckResponse> {
    const body = JSON.stringify(PreflightCheckRequestSchema.parse(req));
    return PreflightCheckResponseSchema.parse(
      await this.tx.requestJson("/v1/preflight/check", { method: "POST", body })
    );
  }

  async preflightRecord(req: PreflightRecordRequest): Promise<PreflightRecordResponse> {
    const body = JSON.stringify(PreflightRecordRequestSchema.parse(req));
    return PreflightRecordResponseSchema.parse(
      await this.tx.requestJson("/v1/preflight/record", { method: "POST", body })
    );
  }

  async preflightInventoryGet(): Promise<PreflightInventoryResponse> {
    return PreflightInventoryResponseSchema.parse(
      await this.tx.requestJson("/v1/preflight/inventory")
    );
  }

  async preflightInventoryPut(req: PreflightInventoryPutRequest): Promise<PreflightInventoryResponse> {
    const body = JSON.stringify(PreflightInventoryPutRequestSchema.parse(req));
    return PreflightInventoryResponseSchema.parse(
      await this.tx.requestJson("/v1/preflight/inventory", { method: "PUT", body })
    );
  }

  async selfImproveArchive(): Promise<SelfImproveArchiveResponse> {
    return SelfImproveArchiveResponseSchema.parse(
      await this.tx.requestJson("/v1/self-improve/archive")
    );
  }

  async selfImproveRestore(id: string): Promise<SelfImproveRestoreResponse> {
    return SelfImproveRestoreResponseSchema.parse(
      await this.tx.requestJson(`/v1/self-improve/restore/${encodeURIComponent(id)}`, {
        method: "POST",
      })
    );
  }
}
