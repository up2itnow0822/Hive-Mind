import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import type { ForageCandidate, MemoryKind } from "@hive-mind/sdk";
import type { WebFetcher, WebPage } from "./types.js";

function isPrivateOrMetadataIp(ip: string): boolean {
  const lower = ip.trim().toLowerCase();
  // IPv4-mapped IPv6 (e.g. ::ffff:169.254.169.254 or ::ffff:127.0.0.1)
  if (lower.startsWith("::ffff:")) {
    return isPrivateOrMetadataIp(lower.slice(7));
  }
  const kind = isIP(lower);
  if (kind === 4) {
    const parts = lower.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT + Alibaba metadata 100.100.100.200
    if (a >= 224) return true; // multicast/reserved
    return false;
  }
  if (kind === 6) {
    if (lower === "::" || lower === "::1") return true;
    if (lower.startsWith("fe8") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb")) {
      return true; // fe80::/10 link-local
    }
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // fc00::/7 ULA
    if (lower.startsWith("ff")) return true; // multicast
    return false;
  }
  return true;
}

/** Validates that a URL is public HTTP(S) and resolves strictly to non-private, non-metadata IPs. */
export async function assertSafePublicUrl(rawUrl: string, allowPrivateNet = false): Promise<URL | null> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
  } catch {
    return null;
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (!host) return null;
  // Always block cloud metadata hostnames even if allowPrivateNet is enabled
  if (
    host === "169.254.169.254" ||
    host === "metadata.google.internal" ||
    host === "metadata.goog" ||
    host === "metadata.azure.internal" ||
    host === "100.100.100.200"
  ) {
    return null;
  }
  if (allowPrivateNet) return parsed;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return null;
  }
  if (isIP(host)) {
    return isPrivateOrMetadataIp(host) ? null : parsed;
  }
  try {
    const records = await lookup(host, { all: true, verbatim: true });
    if (records.length === 0) return null;
    for (const r of records) {
      if (isPrivateOrMetadataIp(r.address)) return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

async function readResponseWithCap(resp: Response, maxBytes: number): Promise<string> {
  if (!resp.body) {
    return (await resp.text()).slice(0, maxBytes);
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let received = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        const remaining = maxBytes - received;
        if (value.byteLength >= remaining) {
          chunks.push(value.subarray(0, remaining));
          received += remaining;
          await reader.cancel();
          break;
        }
        chunks.push(value);
        received += value.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
  }
  const combined = new Uint8Array(received);
  let offset = 0;
  for (const c of chunks) {
    combined.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(combined);
}

/**
 * Live HTTP WebFetcher with DNS/IP SSRF defense, redirect blocking, streaming byte-size cap,
 * timeout, and lightweight HTML text + link extraction.
 */
export class LiveHttpFetcher implements WebFetcher {
  private readonly maxBytes: number;
  private readonly userAgent: string;
  private readonly allowPrivateNet: boolean;

  constructor(opts?: { maxBytes?: number; userAgent?: string; allowPrivateNet?: boolean }) {
    this.maxBytes = opts?.maxBytes ?? 250_000;
    this.userAgent = opts?.userAgent ?? "HiveMindForager/1.0 (+defensive-research-bot)";
    this.allowPrivateNet = opts?.allowPrivateNet ?? false;
  }

  async fetchPage(url: string, timeoutMs: number): Promise<WebPage | null> {
    const parsed = await assertSafePublicUrl(url, this.allowPrivateNet);
    if (!parsed) return null;

    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const resp = await fetch(parsed.toString(), {
        signal: ac.signal,
        redirect: "manual",
        headers: { "user-agent": this.userAgent, accept: "text/html,text/plain,application/json" },
      });
      if (!resp.ok || (resp.status >= 300 && resp.status < 400)) return null;
      const raw = await readResponseWithCap(resp, this.maxBytes);
      const titleMatch = raw.match(/<title[^>]*>([^<]{1,200})<\/title>/i);
      const title = titleMatch ? titleMatch[1].trim() : parsed.hostname;
      const outboundLinks = extractLinks(raw, parsed);
      const bodyText = stripHtml(raw);
      return {
        url: parsed.toString(),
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
