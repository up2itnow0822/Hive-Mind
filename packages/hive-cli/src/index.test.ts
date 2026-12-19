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

  it("rejects genuinely unknown flags fail-closed", () => {
    expect(() => parseCliArgs(["tenants", "--definitely-unknown-flag", "x"])).toThrow(/Unknown flag/);
  });
});
