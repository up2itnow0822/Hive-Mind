import { describe, it, expect } from "vitest";
import type { EgressAuditReport, RecallBid } from "@hive-mind/sdk";
import {
  assertConsentDiscoveryBlock,
  assertOperationEgressRecorded,
  assertRankPromotion,
  assertZeroEgressTelemetry,
} from "./demo-assertions.js";

function makeBid(id: string, q: number): RecallBid {
  return {
    engram_id: id,
    origin_node: "node-a",
    kind: "procedural",
    tier: "short",
    privacy_tier: "local_only",
    content: `content-${id}`,
    redacted: false,
    bid_score: q,
    q_value: q,
    semantic_sim: 0.7,
    hop_depth: 0,
    provenance_sig: "sig",
    corroboration_count: 1,
    untrusted_envelope: false,
    features: [],
  };
}

function makeAudit(overrides: Partial<EgressAuditReport> = {}): EgressAuditReport {
  return {
    federation_policy: {
      mode: "local_only",
      allow_peer_recall: false,
      allow_fl_updates: false,
      allow_gossip: false,
      allow_peer_discovery: false,
      strip_query_metadata: true,
      updated_at: 0,
      updated_by: "test",
    },
    count: 0,
    blocked_count: 0,
    total_bytes_sent: 0,
    entries: [],
    ...overrides,
  };
}

describe("demonstration strict assertion gates (positive & deliberately failing negative fixtures)", () => {
  it("accepts genuine rank promotion (#2 -> #1) with Q separation and rejects already-ranked-#1 or flat Q", () => {
    const before = [makeBid("bad", 0.6), makeBid("good", 0.6)];
    const after = [makeBid("good", 0.81), makeBid("bad", 0.28)];
    const r = assertRankPromotion(before, after, "good", "bad");
    expect(r.beforeGoodRank).toBe(2);
    expect(r.afterGoodRank).toBe(1);

    // Negative fixture 1: good already started at Rank #1 (proves no reranking!)
    const alreadyFirst = [makeBid("good", 0.6), makeBid("bad", 0.6)];
    expect(() => assertRankPromotion(alreadyFirst, after, "good", "bad")).toThrow(/genuine reranking/);

    // Negative fixture 2: feedback failed to flip rank
    expect(() => assertRankPromotion(before, before, "good", "bad")).toThrow(/did not promote/);

    // Negative fixture 3: bad workaround Q did not decrease
    const unDemoted = [makeBid("good", 0.81), makeBid("bad", 0.65)];
    expect(() => assertRankPromotion(before, unDemoted, "good", "bad")).toThrow(/did not decrease/);
  });

  it("accepts ONLY explicit HTTP 403 consent denials and rejects network crashes as false-positive proof", () => {
    expect(() =>
      assertConsentDiscoveryBlock(
        new Error("hived POST /v1/federation/peers failed (403): Outbound peer discovery blocked: federation mode is 'local_only' (allow_peer_discovery=false)")
      )
    ).not.toThrow();

    // Negative fixtures: network outage or 500 error MUST fail!
    expect(() => assertConsentDiscoveryBlock(new Error("fetch failed: ECONNREFUSED"))).toThrow(/403 consent denial/);
    expect(() => assertConsentDiscoveryBlock(new Error("hived POST /v1/federation/peers failed (500): internal error"))).toThrow(/403 consent denial/);
  });

  it("rejects missing/non-zero egress telemetry and verifies isolated per-operation audit rows", () => {
    expect(() => assertZeroEgressTelemetry(makeAudit({ total_bytes_sent: 0 }), "act2")).not.toThrow();
    expect(() => assertZeroEgressTelemetry(makeAudit({ total_bytes_sent: 12 }), "act2")).toThrow(/expected 0/);
    expect(() =>
      assertZeroEgressTelemetry(makeAudit({ total_bytes_sent: undefined as unknown as number }), "act2")
    ).toThrow(/missing numeric/);

    const goodAudit = makeAudit({
      total_bytes_sent: 302,
      entries: [
        {
          id: "e1",
          timestamp: 1,
          direction: "outbound",
          kind: "peer_recall",
          target_peer: "teammate-b",
          endpoint: "http://127.0.0.1:17812/v1/federation/auction",
          bytes_sent: 245,
          fields_sent: ["caller_zone", "query_id", "query_text(scrubbed)"],
          payload_preview: "test",
          metadata_stripped: true,
          allowed: true,
          outcome: "sent",
          http_status: 200,
        },
      ],
    });
    const op = assertOperationEgressRecorded(goodAudit, "peer_recall");
    expect(op.bytes_sent).toBe(245);

    // Negative fixture: network_error or missing kind MUST fail!
    const failedAudit = makeAudit({
      entries: [{ ...goodAudit.entries[0], outcome: "network_error", http_status: null }],
    });
    expect(() => assertOperationEgressRecorded(failedAudit, "peer_recall")).toThrow(/outcome=sent/);
  });
});
