import { HiveHttpError, type EgressAuditReport, type RecallBid } from "@hive-mind/sdk";

/**
 * Strictly asserts exact learned reranking (#2 -> #1) on identical before/after queries:
 * - Before feedback: bad workaround MUST rank exactly #1 AND proven fix MUST rank exactly #2
 * - After feedback: proven fix MUST promote to exact Rank #1
 * - Q-value of proven fix strictly increases; Q-value of bad workaround strictly decreases (or drops out)
 */
export function assertRankPromotion(
  beforeWinners: RecallBid[],
  afterWinners: RecallBid[],
  goodId: string,
  badId: string
): {
  beforeGoodRank: number;
  beforeBadRank: number;
  afterGoodRank: number;
  beforeGoodQ: number;
  afterGoodQ: number;
  beforeBadQ: number;
  afterBadQ: number | null;
} {
  const beforeGoodIdx = beforeWinners.findIndex((w) => w.engram_id === goodId);
  const beforeBadIdx = beforeWinners.findIndex((w) => w.engram_id === badId);
  if (beforeGoodIdx < 0 || beforeBadIdx < 0) {
    throw new Error("Baseline recall did not retrieve both balanced candidate IDs");
  }
  const beforeGoodRank = beforeGoodIdx + 1;
  const beforeBadRank = beforeBadIdx + 1;
  if (beforeBadRank !== 1 || beforeGoodRank !== 2) {
    throw new Error(
      `Expected exact baseline bad=#1 and proven fix=#2 (got bad=#${beforeBadRank}, fix=#${beforeGoodRank}) so post-feedback Rank #1 proves exact #2 -> #1 reranking`
    );
  }
  const beforeGoodQ = beforeWinners[beforeGoodIdx].q_value;
  const beforeBadQ = beforeWinners[beforeBadIdx].q_value;
  if (!Number.isFinite(beforeGoodQ) || !Number.isFinite(beforeBadQ)) {
    throw new Error("Baseline Q-values must be finite numbers");
  }

  const afterGoodIdx = afterWinners.findIndex((w) => w.engram_id === goodId);
  const afterBadIdx = afterWinners.findIndex((w) => w.engram_id === badId);
  const afterGoodRank = afterGoodIdx >= 0 ? afterGoodIdx + 1 : -1;
  if (afterGoodRank !== 1) {
    throw new Error(
      `Proven fix did not promote to exact Rank #1 after feedback (before=#${beforeGoodRank}, after=#${afterGoodRank})`
    );
  }
  const afterGoodQ = afterWinners[afterGoodIdx].q_value;
  const afterBadQ = afterBadIdx >= 0 ? afterWinners[afterBadIdx].q_value : null;
  if (!Number.isFinite(afterGoodQ) || !(afterGoodQ > beforeGoodQ)) {
    throw new Error(`Proven fix Q-value did not increase (${beforeGoodQ} -> ${afterGoodQ})`);
  }
  if (afterBadQ !== null && (!Number.isFinite(afterBadQ) || !(afterBadQ < beforeBadQ))) {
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
 * Strictly validates that a caught peer-discovery error is a structured `HiveHttpError` with
 * numeric HTTP status === 403 AND an explicit consent-denial reason in the response body.
 * Rejects HTTP 500 errors whose body text happens to mention "403" or "local_only", as well as
 * plain network/crash errors.
 */
export function assertConsentDiscoveryBlock(err: unknown): void {
  if (!(err instanceof HiveHttpError)) {
    throw new Error(
      `Expected structured HiveHttpError(403) consent denial for peer discovery, got non-HTTP error: ${
        err instanceof Error ? err.message : String(err)
      }`
    );
  }
  if (err.status !== 403) {
    throw new Error(
      `Expected structured HTTP status === 403 consent denial, got HTTP ${err.status}: ${err.body}`
    );
  }
  const hasConsentReason =
    err.body.includes("allow_peer_discovery") ||
    err.body.includes("local_only") ||
    err.body.includes("Outbound peer discovery blocked");
  if (!hasConsentReason) {
    throw new Error(
      `HTTP 403 did not carry a recognized federation consent denial reason: ${err.body}`
    );
  }
}

/**
 * Strictly validates finite numeric egress telemetry and zero outbound bytes.
 */
export function assertZeroEgressTelemetry(audit: EgressAuditReport, label: string): void {
  if (typeof audit.total_bytes_sent !== "number" || !Number.isFinite(audit.total_bytes_sent)) {
    throw new Error(`${label}: missing finite numeric total_bytes_sent telemetry`);
  }
  if (audit.total_bytes_sent !== 0) {
    throw new Error(`${label}: expected 0 outbound bytes, observed ${audit.total_bytes_sent}B`);
  }
  if (audit.audit_degraded === true) {
    throw new Error(`${label}: audit ledger reported degraded state`);
  }
}

/**
 * Correlates an outbound operation strictly against a pre-operation audit snapshot so historical
 * entries can NEVER certify a failed or skipped current operation:
 * - Requires finite numeric `total_bytes_sent` advancing strictly (`after > before`),
 * - Requires monotonic `lifetime.total_events` advancing strictly when present,
 * - Requires a BRAND-NEW audit entry whose `id` did NOT exist in `beforeAudit.entries`,
 *   matching `expectedKind`, `allowed === true`, `outcome === "sent"`, `http_status === 200`,
 *   finite `bytes_sent > 0`, and optional `expectedTargetPeer`.
 */
export function assertOperationEgressRecorded(
  beforeAudit: EgressAuditReport,
  afterAudit: EgressAuditReport,
  expectedKind: string,
  expectedTargetPeer?: string
): { id: string; bytes_sent: number; outcome: string; http_status: number; fields_sent: string[] } {
  if (
    typeof beforeAudit.total_bytes_sent !== "number" ||
    !Number.isFinite(beforeAudit.total_bytes_sent) ||
    typeof afterAudit.total_bytes_sent !== "number" ||
    !Number.isFinite(afterAudit.total_bytes_sent)
  ) {
    throw new Error("Egress telemetry must expose finite numeric total_bytes_sent before and after operation");
  }
  if (afterAudit.audit_degraded === true) {
    throw new Error(`Egress audit ledger reported degraded state: ${afterAudit.last_audit_error ?? "unknown"}`);
  }
  if (!(afterAudit.total_bytes_sent > beforeAudit.total_bytes_sent)) {
    throw new Error(
      `Expected fresh outbound egress bytes to advance for '${expectedKind}' (before=${beforeAudit.total_bytes_sent}B, after=${afterAudit.total_bytes_sent}B)`
    );
  }
  if (beforeAudit.lifetime && afterAudit.lifetime) {
    if (
      !Number.isFinite(beforeAudit.lifetime.total_events) ||
      !Number.isFinite(afterAudit.lifetime.total_events) ||
      !(afterAudit.lifetime.total_events > beforeAudit.lifetime.total_events)
    ) {
      throw new Error(
        `Expected monotonic lifetime.total_events to advance for '${expectedKind}' (before=${beforeAudit.lifetime.total_events}, after=${afterAudit.lifetime.total_events})`
      );
    }
  }

  const beforeIds = new Set(beforeAudit.entries.map((e) => e.id));
  const freshEntries = afterAudit.entries.filter((e) => !beforeIds.has(e.id));
  const entry = freshEntries.find(
    (e) =>
      e.kind === expectedKind &&
      e.allowed === true &&
      (expectedTargetPeer === undefined || e.target_peer === expectedTargetPeer)
  );
  if (!entry) {
    throw new Error(
      `Expected a fresh (non-stale) allowed '${expectedKind}' audit entry${
        expectedTargetPeer ? ` for peer '${expectedTargetPeer}'` : ""
      }, none found among ${freshEntries.length} new entries`
    );
  }
  if (typeof entry.bytes_sent !== "number" || !Number.isFinite(entry.bytes_sent) || entry.bytes_sent <= 0) {
    throw new Error(`Expected fresh '${expectedKind}' audit bytes_sent > 0, got ${entry.bytes_sent}`);
  }
  if (entry.outcome !== "sent" || entry.http_status !== 200) {
    throw new Error(
      `Expected fresh '${expectedKind}' delivery outcome=sent http_status=200, got outcome=${entry.outcome} status=${entry.http_status}`
    );
  }
  return {
    id: entry.id,
    bytes_sent: entry.bytes_sent,
    outcome: entry.outcome,
    http_status: entry.http_status,
    fields_sent: entry.fields_sent,
  };
}

/**
 * Strictly validates that a cleanup hard-switch response transitioned to the expected target tier.
 */
export function assertCleanupTransition(
  resp: { transition?: { to?: string } } | null | undefined,
  expectedTarget = "archived"
): void {
  if (!resp || !resp.transition || resp.transition.to !== expectedTarget) {
    throw new Error(
      `Expected cleanup transition.to === '${expectedTarget}', got '${resp?.transition?.to ?? "missing"}'`
    );
  }
}
