import type { SearchProvider } from "./types.js";
import { assertSafePublicUrl } from "./forager.js";

const SEARCH_TIMEOUT_MS = 8_000;

/** Brave Web Search API adapter (`BRAVE_API_KEY`). */
export class BraveSearchProvider implements SearchProvider {
  private readonly apiKey: string;
  private readonly endpoint: string;

  constructor(apiKey: string, endpoint = "https://api.search.brave.com/res/v1/web/search") {
    this.apiKey = apiKey;
    this.endpoint = endpoint;
  }

  async search(query: string, limit: number): Promise<string[]> {
    const url = new URL(this.endpoint);
    url.searchParams.set("q", query);
    url.searchParams.set("count", String(Math.min(20, Math.max(1, limit))));
    const resp = await fetch(url, {
      signal: AbortSignal.timeout(SEARCH_TIMEOUT_MS),
      headers: {
        Accept: "application/json",
        "X-Subscription-Token": this.apiKey,
      },
    });
    if (!resp.ok) return [];
    const data = (await resp.json()) as {
      web?: { results?: Array<{ url?: string }> };
    };
    return (data.web?.results ?? [])
      .map((r) => r.url)
      .filter((u): u is string => typeof u === "string" && u.startsWith("http"))
      .slice(0, limit);
  }
}

/** Tavily Search API adapter (`TAVILY_API_KEY`). */
export class TavilySearchProvider implements SearchProvider {
  private readonly apiKey: string;
  private readonly endpoint: string;

  constructor(apiKey: string, endpoint = "https://api.tavily.com/search") {
    this.apiKey = apiKey;
    this.endpoint = endpoint;
  }

  async search(query: string, limit: number): Promise<string[]> {
    const resp = await fetch(this.endpoint, {
      method: "POST",
      signal: AbortSignal.timeout(SEARCH_TIMEOUT_MS),
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        api_key: this.apiKey,
        query,
        max_results: Math.min(20, Math.max(1, limit)),
      }),
    });
    if (!resp.ok) return [];
    const data = (await resp.json()) as { results?: Array<{ url?: string }> };
    return (data.results ?? [])
      .map((r) => r.url)
      .filter((u): u is string => typeof u === "string" && u.startsWith("http"))
      .slice(0, limit);
  }
}

/** Exa Neural Search API adapter (`EXA_API_KEY`). */
export class ExaSearchProvider implements SearchProvider {
  private readonly apiKey: string;
  private readonly endpoint: string;

  constructor(apiKey: string, endpoint = "https://api.exa.ai/search") {
    this.apiKey = apiKey;
    this.endpoint = endpoint;
  }

  async search(query: string, limit: number): Promise<string[]> {
    const resp = await fetch(this.endpoint, {
      method: "POST",
      signal: AbortSignal.timeout(SEARCH_TIMEOUT_MS),
      headers: {
        "content-type": "application/json",
        "x-api-key": this.apiKey,
      },
      body: JSON.stringify({
        query,
        numResults: Math.min(20, Math.max(1, limit)),
      }),
    });
    if (!resp.ok) return [];
    const data = (await resp.json()) as { results?: Array<{ url?: string }> };
    return (data.results ?? [])
      .map((r) => r.url)
      .filter((u): u is string => typeof u === "string" && u.startsWith("http"))
      .slice(0, limit);
  }
}

/**
 * Zero-API-key RSS / Atom / XML Sitemap discovery provider.
 * Fetches feed or sitemap XML URLs (with SSRF defense, redirect blocking & timeout)
 * and returns links matching query keywords.
 */
export class FeedSitemapSearchProvider implements SearchProvider {
  private readonly feedUrls: string[];
  private readonly allowPrivateNet: boolean;

  constructor(feedUrls: string[], opts?: { allowPrivateNet?: boolean }) {
    this.feedUrls = feedUrls;
    this.allowPrivateNet = opts?.allowPrivateNet ?? false;
  }

  async search(query: string, limit: number): Promise<string[]> {
    const terms = query
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length >= 3);
    const found: Array<{ url: string; score: number }> = [];

    for (const feed of this.feedUrls) {
      try {
        const safe = await assertSafePublicUrl(feed, this.allowPrivateNet);
        if (!safe) continue;
        const resp = await fetch(safe.toString(), {
          signal: AbortSignal.timeout(SEARCH_TIMEOUT_MS),
          redirect: "manual",
          headers: { accept: "application/xml,text/xml,application/rss+xml,application/atom+xml" },
        });
        if (!resp.ok || (resp.status >= 300 && resp.status < 400)) continue;
        const xml = (await resp.text()).slice(0, 500_000);
        const locs = [
          ...Array.from(xml.matchAll(/<loc>\s*(https?:\/\/[^<\s]+)\s*<\/loc>/gi), (m) => m[1]),
          ...Array.from(xml.matchAll(/<link[^>]*>\s*(https?:\/\/[^<\s]+)\s*<\/link>/gi), (m) => m[1]),
          ...Array.from(xml.matchAll(/<link[^>]+href=["'](https?:\/\/[^"']+)["']/gi), (m) => m[1]),
        ];
        for (const u of locs) {
          const lower = u.toLowerCase();
          const score = terms.reduce((acc, t) => acc + (lower.includes(t) ? 1 : 0), 0);
          found.push({ url: u, score });
        }
      } catch {
        // skip unreachable feed
      }
    }

    found.sort((a, b) => b.score - a.score);
    return Array.from(new Set(found.map((f) => f.url))).slice(0, limit);
  }
}

/** Fans out across multiple search providers in parallel and deduplicates discovered URLs. */
export class CompositeSearchProvider implements SearchProvider {
  private readonly providers: SearchProvider[];

  constructor(providers: SearchProvider[]) {
    this.providers = providers;
  }

  async search(query: string, limit: number): Promise<string[]> {
    const batches = await Promise.all(
      this.providers.map((p) => p.search(query, limit).catch(() => [] as string[]))
    );
    const dedup = new Set<string>();
    for (const urls of batches) {
      for (const u of urls) {
        dedup.add(u);
        if (dedup.size >= limit) return Array.from(dedup);
      }
    }
    return Array.from(dedup);
  }
}

/** Auto-constructs a CompositeSearchProvider from configured environment API keys. */
export function buildSearchProviderFromEnv(
  env: Record<string, string | undefined> = process.env
): SearchProvider | null {
  const providers: SearchProvider[] = [];
  if (env.BRAVE_API_KEY) providers.push(new BraveSearchProvider(env.BRAVE_API_KEY));
  if (env.TAVILY_API_KEY) providers.push(new TavilySearchProvider(env.TAVILY_API_KEY));
  if (env.EXA_API_KEY) providers.push(new ExaSearchProvider(env.EXA_API_KEY));
  if (providers.length === 0) return null;
  return providers.length === 1 ? providers[0] : new CompositeSearchProvider(providers);
}
