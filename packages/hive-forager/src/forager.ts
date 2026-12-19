import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import type { ForageCandidate, MemoryKind } from "@hive-mind/sdk";
import type { WebFetcher, WebPage } from "./types.js";

function parseIpv6Segments(ip: string): number[] | null {
  const lower = ip.trim().toLowerCase();
  const [head, tail] = lower.split("::");
  if (lower.split("::").length > 2) return null;
  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = tok.split(".").map(Number);
        if (v4.length !== 4 || v4.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        const val = parseInt(tok, 16);
        if (Number.isNaN(val) || val < 0 || val > 0xffff) return null;
        out.push(val);
      }
    }
    return out;
  };
  const left = parsePart(head);
  const right = tail !== undefined ? parsePart(tail) : [];
  if (!left || !right) return null;
  if (tail === undefined) {
    return left.length === 8 ? left : null;
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isCloudMetadataOrSpecialIpv4(a: number, b: number, c: number, d: number): boolean {
  if (a === 0 || (a === 169 && b === 254) || a >= 224) return true;
  if (a === 100 && b === 100 && c === 100 && d === 200) return true; // Alibaba IMDS
  return false;
}

function isAlwaysBlockedMetadataIp(ip: string): boolean {
  const lower = ip.trim().toLowerCase();
  const kind = isIP(lower);
  if (kind === 4) {
    const p = lower.split(".").map(Number);
    return p.length !== 4 || p.some((n) => Number.isNaN(n)) || isCloudMetadataOrSpecialIpv4(p[0], p[1], p[2], p[3]);
  }
  if (kind === 6) {
    const segs = parseIpv6Segments(lower);
    if (!segs) return true;
    const isZero = segs.every((s) => s === 0);
    const isLoopback = segs.slice(0, 7).every((s) => s === 0) && segs[7] === 1;
    // Always block AWS EC2 IPv6 IMDS (fd00:ec2::/32), link-local (fe80::/10), site-local (fec0::/10), multicast (ff00::/8), unspecified (::)
    if (isZero || (segs[0] === 0xfd00 && segs[1] === 0x0ec2) || (segs[0] & 0xffc0) === 0xfe80 || (segs[0] & 0xffc0) === 0xfec0 || (segs[0] & 0xff00) === 0xff00) {
      return true;
    }
    // Check embedded IPv4 in IPv4-mapped (::ffff:0:0/96), IPv4-compat (::/96), and NAT64 (64:ff9b::/96)
    const isV4Mapped = segs.slice(0, 5).every((s) => s === 0) && segs[5] === 0xffff;
    const isV4Compat = segs.slice(0, 6).every((s) => s === 0) && !isZero && !isLoopback;
    const isNat64 = segs[0] === 0x0064 && segs[1] === 0xff9b;
    if (isV4Mapped || isV4Compat || isNat64) {
      const a = (segs[6] >> 8) & 0xff;
      const b = segs[6] & 0xff;
      const c = (segs[7] >> 8) & 0xff;
      const d = segs[7] & 0xff;
      return isCloudMetadataOrSpecialIpv4(a, b, c, d);
    }
    return false;
  }
  return false;
}

function isPrivateOrMetadataIp(ip: string): boolean {
  const lower = ip.trim().toLowerCase();
  if (isAlwaysBlockedMetadataIp(lower)) return true;
  const kind = isIP(lower);
  if (kind === 4) {
    const parts = lower.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 10 || a === 127) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (kind === 6) {
    const segs = parseIpv6Segments(lower);
    if (!segs) return true;
    const isLoopback = segs.slice(0, 7).every((s) => s === 0) && segs[7] === 1;
    if (isLoopback || (segs[0] & 0xfe00) === 0xfc00) return true; // ::1 or fc00::/7 ULA
    const isV4Mapped = segs.slice(0, 5).every((s) => s === 0) && segs[5] === 0xffff;
    const isV4Compat = segs.slice(0, 6).every((s) => s === 0);
    const isNat64 = segs[0] === 0x0064 && segs[1] === 0xff9b;
    if (isV4Mapped || isV4Compat || isNat64) {
      const a = (segs[6] >> 8) & 0xff;
      const b = segs[6] & 0xff;
      const c = (segs[7] >> 8) & 0xff;
      const d = segs[7] & 0xff;
      return isPrivateOrMetadataIp(`${a}.${b}.${c}.${d}`);
    }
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
  // Always block cloud metadata hostnames & IPv4/IPv6 IMDS/NAT64/compat addresses even if allowPrivateNet is enabled
  if (
    host === "metadata.google.internal" ||
    host === "metadata.goog" ||
    host === "metadata.azure.internal" ||
    host === "instance-data"
  ) {
    return null;
  }
  if (isIP(host)) {
    if (isAlwaysBlockedMetadataIp(host)) return null;
    if (!allowPrivateNet && isPrivateOrMetadataIp(host)) return null;
    return parsed;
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
    this.userAgent = opts?.userAgent ?? "HiveMindForager/1.1 (+defensive-research-bot)";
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
