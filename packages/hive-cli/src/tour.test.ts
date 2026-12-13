import { describe, it, expect } from "vitest";
import { HiveHttpError, type EgressAuditReport, type RecallBid } from "@hive-mind/sdk";
import {
  assertCleanupTransition,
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
    durable_audit_store: true,
    audit_degraded: false,
    count: 0,
    blocked_count: 0,
    total_bytes_sent: 0,
    lifetime: {
      total_events: 0,
      allowed_events: 0,
      blocked_events: 0,
      total_bytes_sent: 0,
      confirmed_bytes_sent: 0,
    },
    entries: [],
    ...overrides,
  };
}

describe("demonstration strict assertion gates (positive & deliberately failing negative fixtures)", () => {
  it("accepts ONLY exact #2 -> #1 rank promotion and rejects #3 -> #1, #1 -> #1, or un-demoted Q", () => {
    const before = [makeBid("bad", 0.6), makeBid("good", 0.6)];
    const after = [makeBid("good", 0.81), makeBid("bad", 0.28)];
    const r = assertRankPromotion(before, after, "good", "bad");
    expect(r.beforeBadRank).toBe(1);
    expect(r.beforeGoodRank).toBe(2);
    expect(r.afterGoodRank).toBe(1);

    // Negative fixture 1: good started at #3 (bad #1, noise #2, good #3) -> MUST fail exact #2 -> #1!
    const startedThird = [makeBid("bad", 0.6), makeBid("noise", 0.59), makeBid("good", 0.58)];
    expect(() => assertRankPromotion(startedThird, after, "good", "bad")).toThrow(/exact baseline bad=#1 and proven fix=#2/);

    // Negative fixture 2: bad at #2, good at #3 -> MUST fail!
    const badSecond = [makeBid("noise", 0.61), makeBid("bad", 0.6), makeBid("good", 0.58)];
    expect(() => assertRankPromotion(badSecond, after, "good", "bad")).toThrow(/exact baseline bad=#1 and proven fix=#2/);

    // Negative fixture 3: good already started at Rank #1 -> MUST fail!
    const alreadyFirst = [makeBid("good", 0.6), makeBid("bad", 0.6)];
    expect(() => assertRankPromotion(alreadyFirst, after, "good", "bad")).toThrow(/exact baseline bad=#1 and proven fix=#2/);

    // Negative fixture 4: feedback failed to promote to #1
    expect(() => assertRankPromotion(before, before, "good", "bad")).toThrow(/exact Rank #1/);

    // Negative fixture 5: bad workaround Q did not decrease
    const unDemoted = [makeBid("good", 0.81), makeBid("bad", 0.65)];
    expect(() => assertRankPromotion(before, unDemoted, "good", "bad")).toThrow(/did not decrease/);
  });

  it("requires structured HiveHttpError with numeric status === 403 and rejects HTTP 500 spoofing '403 local_only' in body", () => {
    const real403 = new HiveHttpError(
      "POST",
      "/v1/federation/peers",
      403,
      "Forbidden",
      "Outbound peer discovery blocked: federation mode is 'local_only' (allow_peer_discovery=false)"
    );
    expect(() => assertConsentDiscoveryBlock(real403)).not.toThrow();

    // Negative fixture 1: HTTP 500 whose body text literally contains "403 local_only" -> MUST fail!
    const spoofed500 = new HiveHttpError(
      "POST",
      "/v1/federation/peers",
      500,
      "Internal Server Error",
      "upstream panic: 403 Outbound peer discovery blocked local_only allow_peer_discovery=false"
    );
    expect(() => assertConsentDiscoveryBlock(spoofed500)).toThrow(/HTTP status === 403/);

    // Negative fixture 2: Unstructured plain Error containing "403 local_only" -> MUST fail!
    expect(() =>
      assertConsentDiscoveryBlock(
        new Error("hived POST /v1/federation/peers failed (403): local_only allow_peer_discovery=false")
      )
    ).toThrow(/structured HiveHttpError/);

    // Negative fixture 3: Network outage -> MUST fail!
    expect(() => assertConsentDiscoveryBlock(new Error("fetch failed: ECONNREFUSED"))).toThrow(/structured HiveHttpError/);
  });

  it("correlates fresh audit entries via pre/post ledger delta and rejects stale entries, NaN telemetry, and failed cleanup", () => {
    expect(() => assertZeroEgressTelemetry(makeAudit({ total_bytes_sent: 0 }), "act2")).not.toThrow();
    expect(() => assertZeroEgressTelemetry(makeAudit({ total_bytes_sent: 12 }), "act2")).toThrow(/expected 0/);
    expect(() => assertZeroEgressTelemetry(makeAudit({ total_bytes_sent: Number.NaN }), "act2")).toThrow(/finite numeric/);
    expect(() =>
      assertZeroEgressTelemetry(makeAudit({ total_bytes_sent: undefined as unknown as number }), "act2")
    ).toThrow(/finite numeric/);

    const historicalEntry = {
      id: "old-hist-1",
      timestamp: 1000,
      direction: "outbound",
      kind: "peer_recall",
      target_peer: "teammate-b",
      endpoint: "http://127.0.0.1:17812/v1/federation/auction",
      bytes_sent: 245,
      fields_sent: ["caller_zone", "query_id", "query_text(scrubbed)"],
      payload_preview: "historical",
      metadata_stripped: true,
      allowed: true,
      outcome: "sent",
      http_status: 200,
    };
    const beforeAudit = makeAudit({
      total_bytes_sent: 245,
      count: 1,
      lifetime: {
        total_events: 1,
        allowed_events: 1,
        blocked_events: 0,
        total_bytes_sent: 245,
        confirmed_bytes_sent: 245,
      },
      entries: [historicalEntry],
    });

    // Negative fixture 1: Stale audit (unchanged ledger with only historicalEntry) -> MUST fail!
    expect(() =>
      assertOperationEgressRecorded(beforeAudit, beforeAudit, "peer_recall", "teammate-b")
    ).toThrow(/fresh outbound egress bytes to advance/);

    // Negative fixture 2: Bytes advanced from an unrelated kind (peer_discovery), while only historical peer_recall exists -> MUST fail!
    const unrelatedNewAudit = makeAudit({
      total_bytes_sent: 300,
      count: 2,
      lifetime: {
        total_events: 2,
        allowed_events: 2,
        blocked_events: 0,
        total_bytes_sent: 300,
        confirmed_bytes_sent: 300,
      },
      entries: [
        { ...historicalEntry, id: "new-disc-2", kind: "peer_discovery", bytes_sent: 55 },
        historicalEntry,
      ],
    });
    expect(() =>
      assertOperationEgressRecorded(beforeAudit, unrelatedNewAudit, "peer_recall", "teammate-b")
    ).toThrow(/fresh \(non-stale\) allowed 'peer_recall'/);

    // Positive: Brand-new peer_recall entry with advancing counters -> PASS!
    const freshAudit = makeAudit({
      total_bytes_sent: 495,
      count: 2,
      lifetime: {
        total_events: 2,
        allowed_events: 2,
        blocked_events: 0,
        total_bytes_sent: 495,
        confirmed_bytes_sent: 495,
      },
      entries: [
        { ...historicalEntry, id: "fresh-recall-2", bytes_sent: 250 },
        historicalEntry,
      ],
    });
    const op = assertOperationEgressRecorded(beforeAudit, freshAudit, "peer_recall", "teammate-b");
    expect(op.id).toBe("fresh-recall-2");
    expect(op.bytes_sent).toBe(250);

    // Negative fixture 3: Fresh entry with network_error -> MUST fail!
    const failedFreshAudit = makeAudit({
      ...freshAudit,
      entries: [
        { ...historicalEntry, id: "fresh-recall-3", bytes_sent: 250, outcome: "network_error", http_status: null },
        historicalEntry,
      ],
    });
    expect(() =>
      assertOperationEgressRecorded(beforeAudit, failedFreshAudit, "peer_recall", "teammate-b")
    ).toThrow(/outcome=sent/);

    // Cleanup transition assertions (positive + negative)
    expect(() => assertCleanupTransition({ transition: { to: "archived" } })).not.toThrow();
    expect(() => assertCleanupTransition({ transition: { to: "short" } })).toThrow(/transition\.to === 'archived'/);
    expect(() => assertCleanupTransition(null)).toThrow(/transition\.to === 'archived'/);
  });
});
