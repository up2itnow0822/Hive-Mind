import { describe, expect, it } from "vitest";
import { parseCliArgs } from "./index.js";

describe("HIVE CLI argument parser (v2.0.1 Enterprise flags)", () => {
  it("parses every Enterprise CLI command and flag published in README.md", () => {
    const cases: Array<{ argv: string[]; pos: string[]; flags: Record<string, string> }> = [
      {
        argv: ["tenants", "create", "acme", "--name", "Acme Corp"],
        pos: ["tenants", "create", "acme"],
        flags: { "--name": "Acme Corp" },
      },
      {
        argv: ["keys", "create", "--tenant", "acme", "--role", "operator", "--label", "ci-bot", "--ttl", "86400"],
        pos: ["keys", "create"],
        flags: { "--tenant": "acme", "--role": "operator", "--label": "ci-bot", "--ttl": "86400" },
      },
      {
        argv: ["keys", "revoke", "--key-id", "key-123", "--reason", "rotated"],
        pos: ["keys", "revoke"],
        flags: { "--key-id": "key-123", "--reason": "rotated" },
      },
      {
        argv: ["audit", "list", "--tenant", "acme", "--limit", "25"],
        pos: ["audit", "list"],
        flags: { "--tenant": "acme", "--limit": "25" },
      },
      {
        argv: ["fleet", "revoke", "--node-id", "edge-01", "--reason", "retired"],
        pos: ["fleet", "revoke"],
        flags: { "--node-id": "edge-01", "--reason": "retired" },
      },
      {
        argv: ["analytics", "--tenant", "acme", "--k-min", "1"],
        pos: ["analytics"],
        flags: { "--tenant": "acme", "--k-min": "1" },
      },
      {
        argv: ["marketplace", "install", "--id", "claude-code-enterprise"],
        pos: ["marketplace", "install"],
        flags: { "--id": "claude-code-enterprise" },
      },
      {
        argv: ["marketplace", "uninstall", "claude-code-enterprise"],
        pos: ["marketplace", "uninstall", "claude-code-enterprise"],
        flags: {},
      },
      {
        argv: ["marketplace", "revoke", "claude-code-enterprise", "--reason", "cve"],
        pos: ["marketplace", "revoke", "claude-code-enterprise"],
        flags: { "--reason": "cve" },
      },
    ];

    for (const tc of cases) {
      const parsed = parseCliArgs(tc.argv);
      expect(parsed.positional).toEqual(tc.pos);
      for (const [k, v] of Object.entries(tc.flags)) {
        expect(parsed.flags.get(k)).toBe(v);
      }
    }
  });

  it("parses every Cortex CLI command and flag", () => {
    const cases: Array<{
      argv: string[];
      pos: string[];
      flags: Record<string, string>;
      bools?: string[];
    }> = [
      {
        argv: ["turbo-recall", "--top-k", "12", "--fusion", "rrf", "--rrf-k", "60", "--no-blood"],
        pos: ["turbo-recall"],
        flags: { "--top-k": "12", "--fusion": "rrf", "--rrf-k": "60" },
        bools: ["--no-blood"],
      },
      {
        argv: ["snapshot", "--limit", "500", "--tier", "long", "--tag", "cortex", "--include-quarantined"],
        pos: ["snapshot"],
        flags: { "--limit": "500", "--tier": "long", "--tag": "cortex" },
        bools: ["--include-quarantined"],
      },
      {
        argv: ["layout", "--iterations", "120", "--theta", "0.9", "--no-layout"],
        pos: ["layout"],
        flags: { "--iterations": "120", "--theta": "0.9" },
        bools: ["--no-layout"],
      },
      {
        argv: ["sync", "--path", "/vault", "--direction", "bidirectional", "--dry-run", "--no-canvas", "--no-bases"],
        pos: ["sync"],
        flags: { "--path": "/vault", "--direction": "bidirectional" },
        bools: ["--dry-run", "--no-canvas", "--no-bases"],
      },
      {
        argv: ["canvas", "--group-by", "cluster", "--format", "json", "--out", "HiveCortex.canvas"],
        pos: ["canvas"],
        flags: { "--group-by": "cluster", "--format": "json", "--out": "HiveCortex.canvas" },
      },
      {
        argv: ["bases", "--preset", "tier_kanban", "--format", "yaml"],
        pos: ["bases"],
        flags: { "--preset": "tier_kanban", "--format": "yaml" },
      },
      {
        argv: ["decide", "ibx_123", "--action", "promote", "--target-tier", "long", "--snooze-secs", "3600"],
        pos: ["decide", "ibx_123"],
        flags: { "--action": "promote", "--target-tier": "long", "--snooze-secs": "3600" },
      },
      {
        argv: ["discover", "--mode", "bridge", "--anchors", "a,b", "--min-distance", "2", "--enqueue"],
        pos: ["discover"],
        flags: { "--mode": "bridge", "--anchors": "a,b", "--min-distance": "2" },
        bools: ["--enqueue"],
      },
      {
        argv: ["cycle", "--no-psi", "--level", "2", "--action-kind", "skill_update", "--explicit-go", "--cost-cap-usd", "1.5"],
        pos: ["cycle"],
        flags: { "--level": "2", "--action-kind": "skill_update", "--cost-cap-usd": "1.5" },
        bools: ["--no-psi", "--explicit-go"],
      },
    ];

    for (const tc of cases) {
      const parsed = parseCliArgs(tc.argv);
      expect(parsed.positional).toEqual(tc.pos);
      for (const [k, v] of Object.entries(tc.flags)) {
        expect(parsed.flags.get(k)).toBe(v);
      }
      for (const b of tc.bools ?? []) {
        expect(parsed.bools.has(b)).toBe(true);
      }
    }
  });

  it("rejects genuinely unknown flags fail-closed", () => {
    expect(() => parseCliArgs(["tenants", "--definitely-unknown-flag", "x"])).toThrow(/Unknown flag/);
  });
});
