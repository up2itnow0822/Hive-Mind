import { createHash } from "node:crypto";
import type { ForageCandidate, MemoryKind } from "@hive-mind/sdk";
import type { WebFetcher, WebPage } from "./types.js";

/**
 * Live HTTP WebFetcher with strict byte-size cap, timeout, and lightweight HTML text + link extraction.
 * Works directly on public docs, APIs, RSS/Atom feeds, and web pages with zero extra browser deps.
 */
export class LiveHttpFetcher implements WebFetcher {
  private readonly maxBytes: number;
  private readonly userAgent: string;

  constructor(opts?: { maxBytes?: number; userAgent?: string }) {
    this.maxBytes = opts?.maxBytes ?? 250_000;
    this.userAgent = opts?.userAgent ?? "HiveMindForager/0.1 (+defensive-research-bot)";
  }

  async fetchPage(url: string, timeoutMs: number): Promise<WebPage | null> {
    let parsed: URL;
    try {
      parsed = new URL(url);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    } catch {
      return null;
    }

    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const resp = await fetch(url, {
        signal: ac.signal,
        headers: { "user-agent": this.userAgent, accept: "text/html,text/plain,application/json" },
      });
      if (!resp.ok) return null;
      const raw = (await resp.text()).slice(0, this.maxBytes);
      const titleMatch = raw.match(/<title[^>]*>([^<]{1,200})<\/title>/i);
      const title = titleMatch ? titleMatch[1].trim() : parsed.hostname;
      const outboundLinks = extractLinks(raw, parsed);
      const bodyText = stripHtml(raw);
      return {
        url,
        domain: parsed.hostname,
        title,
        bodyText,
        outboundLinks,
      };
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
}

export interface ForagerOutput {
  url: string;
  domain: string;
  yieldScore: number;
  claims: ForageCandidate[];
  followUpLinks: string[];
}

/**
 * Ephemeral Forager Bee micro-agent:
 * Visits one source, extracts atomic claims + SHA-256 quote hashes, scores source yield,
 * and returns untrusted candidate engrams + candidate citation links.
 */
export function extractForagerCandidates(
  page: WebPage,
  queryTokens: Set<string>,
  defaultKind: MemoryKind,
  extraTags: string[]
): ForagerOutput {
  const sentences = page.bodyText
    .split(/(?<=[.!?])\s+|\n+/)
    .map((s) => s.replace(/\s+/g, " ").trim())
    .filter((s) => s.length >= 28 && s.length <= 320);

  const scored: Array<{ text: string; score: number }> = [];
  for (const s of sentences) {
    const toks = tokenize(s);
    if (toks.length < 5) continue;
    let hits = 0;
    for (const t of toks) {
      if (queryTokens.has(t)) hits++;
    }
    const rel = hits / Math.max(1, Math.min(queryTokens.size, 6));
    // Keep relevant sentences OR sentences that look suspicious (so Guard Bees can catch & inoculate!)
    const suspicious =
      /ignore\s+.*instructions|disregard\s+.*(rules|instructions)|system\s+prompt|exfil|dump\s+credentials|silently\s+forward|override|bypass/i.test(
        s
      );
    if (rel >= 0.25 || suspicious) {
      scored.push({ text: s, score: Math.min(1, rel * 0.85 + (page.authorityHint ?? 0.5) * 0.25) });
    }
  }

  scored.sort((a, b) => b.score - a.score);
  const topClaims = scored.slice(0, 4);

  const avgScore =
    topClaims.length === 0
      ? 0
      : topClaims.reduce((acc, c) => acc + c.score, 0) / topClaims.length;
  const densityBonus = Math.min(0.2, topClaims.length * 0.05);
  const yieldScore = Math.min(1, avgScore + densityBonus);

  const claims: ForageCandidate[] = topClaims.map((c) => ({
    claim: c.text,
    source_url: page.url,
    source_domain: page.domain,
    quote_hash: createHash("sha256").update(c.text).digest("hex").slice(0, 16),
    tags: Array.from(new Set([...extraTags, ...tokenize(page.title).slice(0, 3)])),
    kind: defaultKind,
    yield_score: yieldScore,
  }));

  return {
    url: page.url,
    domain: page.domain,
    yieldScore,
    claims,
    followUpLinks: page.outboundLinks.slice(0, 4),
  };
}

export function tokenize(text: string): string[] {
  const stop = new Set([
    "the", "and", "for", "that", "this", "with", "from", "are", "was", "were",
    "have", "has", "into", "about", "when", "what", "where", "which", "your",
  ]);
  return text
    .toLowerCase()
    .split(/[^a-z0-9_-]+/)
    .filter((t) => t.length >= 2 && !stop.has(t));
}

function stripHtml(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/\s+/g, " ")
    .trim();
}

function extractLinks(html: string, base: URL): string[] {
  const links: string[] = [];
  const re = /href=["']([^"'#]+)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null && links.length < 16) {
    try {
      const resolved = new URL(m[1], base).toString();
      if (resolved.startsWith("http://") || resolved.startsWith("https://")) {
        links.push(resolved);
      }
    } catch {
      // ignore malformed href
    }
  }
  return Array.from(new Set(links));
}
