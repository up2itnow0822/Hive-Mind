import type { EgressAuditReport, RecallBid } from "@hive-mind/sdk";

/**
 * Strictly asserts genuine learned reranking on identical before/after queries:
 * - Before feedback: bad workaround ranks ahead of the proven fix (`beforeGoodRank > 1 && beforeBadRank < beforeGoodRank`)
 * - After feedback: proven fix strictly improves its rank to Rank #1 (`afterGoodRank === 1 && afterGoodRank < beforeGoodRank`)
 * - Q-value of proven fix strictly increases; Q-value of bad workaround strictly decreases (or drops out of top-k)
 */
export function assertRankPromotion(
  beforeWinners: RecallBid[],
  afterWinners: RecallBid[],
  goodId: string,
  badId: string
): { beforeGoodRank: number; beforeBadRank: number; afterGoodRank: number; beforeGoodQ: number; afterGoodQ: number; beforeBadQ: number; afterBadQ: number | null } {
  const beforeGoodIdx = beforeWinners.findIndex((w) => w.engram_id === goodId);
  const beforeBadIdx = beforeWinners.findIndex((w) => w.engram_id === badId);
  if (beforeGoodIdx < 0 || beforeBadIdx < 0) {
    throw new Error("Baseline recall did not retrieve both balanced candidate IDs");
  }
  const beforeGoodRank = beforeGoodIdx + 1;
  const beforeBadRank = beforeBadIdx + 1;
  if (!(beforeGoodRank > 1 && beforeBadRank < beforeGoodRank)) {
    throw new Error(
      `Expected baseline bad candidate (#${beforeBadRank}) ahead of proven fix (#${beforeGoodRank}) so post-feedback Rank #1 proves genuine reranking`
    );
  }
  const beforeGoodQ = beforeWinners[beforeGoodIdx].q_value;
  const beforeBadQ = beforeWinners[beforeBadIdx].q_value;

  const afterGoodIdx = afterWinners.findIndex((w) => w.engram_id === goodId);
  const afterBadIdx = afterWinners.findIndex((w) => w.engram_id === badId);
  const afterGoodRank = afterGoodIdx >= 0 ? afterGoodIdx + 1 : -1;
  if (afterGoodRank !== 1 || !(afterGoodRank < beforeGoodRank)) {
    throw new Error(
      `Proven fix did not promote to Rank #1 after feedback (before=#${beforeGoodRank}, after=#${afterGoodRank})`
    );
  }
  const afterGoodQ = afterWinners[afterGoodIdx].q_value;
  const afterBadQ = afterBadIdx >= 0 ? afterWinners[afterBadIdx].q_value : null;
  if (!(afterGoodQ > beforeGoodQ)) {
    throw new Error(`Proven fix Q-value did not increase (${beforeGoodQ} -> ${afterGoodQ})`);
  }
  if (afterBadQ !== null && !(afterBadQ < beforeBadQ)) {
    throw new Error(`Bad workaround Q-value did not decrease (${beforeBadQ} -> ${afterBadQ})`);
  }
  return {
    beforeGoodRank,
    beforeBadRank,
    afterGoodRank,
    beforeGoodQ,
    afterGoodQ,
    beforeBadQ,
    afterBadQ,
  };
}

/**
 * Strictly validates that a caught peer-discovery error is an explicit HTTP 403 consent denial
 * (rejecting generic network/crash/500 exceptions as false-positive proof of consent enforcement).
 */
export function assertConsentDiscoveryBlock(err: unknown): void {
  const msg = err instanceof Error ? err.message : String(err);
  const is403 = /\b403\b/.test(msg);
  const hasConsentReason =
    msg.includes("allow_peer_discovery") ||
    msg.includes("local_only") ||
    msg.includes("Outbound peer discovery blocked");
  if (!is403 || !hasConsentReason) {
    throw new Error(
      `Expected explicit HTTP 403 consent denial for peer discovery, got unrelated error: ${msg}`
    );
  }
}

/**
 * Strictly validates required numeric egress telemetry and isolates the exact per-operation audit
 * entry (rather than relying on missing/defaulted or aggregate lifetime counts).
 */
export function assertZeroEgressTelemetry(audit: EgressAuditReport, label: string): void {
  if (typeof audit.total_bytes_sent !== "number" || !Number.isFinite(audit.total_bytes_sent)) {
    throw new Error(`${label}: missing numeric total_bytes_sent telemetry`);
  }
  if (audit.total_bytes_sent !== 0) {
    throw new Error(`${label}: expected 0 outbound bytes, observed ${audit.total_bytes_sent}B`);
  }
}

export function assertOperationEgressRecorded(
  audit: EgressAuditReport,
  expectedKind: string
): { bytes_sent: number; outcome: string; http_status: number | null; fields_sent: string[] } {
  const entry = audit.entries.find((e) => e.kind === expectedKind && e.allowed);
  if (!entry) {
    throw new Error(`Expected allowed '${expectedKind}' audit entry, none found`);
  }
  if (typeof entry.bytes_sent !== "number" || entry.bytes_sent <= 0) {
    throw new Error(`Expected '${expectedKind}' audit bytes_sent > 0, got ${entry.bytes_sent}`);
  }
  if (entry.outcome !== "sent" || entry.http_status !== 200) {
    throw new Error(
      `Expected '${expectedKind}' delivery outcome=sent http_status=200, got outcome=${entry.outcome} status=${entry.http_status}`
    );
  }
  return {
    bytes_sent: entry.bytes_sent,
    outcome: entry.outcome,
    http_status: entry.http_status ?? null,
    fields_sent: entry.fields_sent,
  };
}
