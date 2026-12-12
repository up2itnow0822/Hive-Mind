import type { ForageCandidate, HiveClient } from "@hive-mind/sdk";
import { extractForagerCandidates, tokenize } from "./forager.js";
import type {
  ForagerSwarmConfig,
  ForageSwarmResult,
  SearchProvider,
  WaggleEvent,
  WebFetcher,
} from "./types.js";

export const DEFAULT_FORAGER_CONFIG: ForagerSwarmConfig = {
  maxForagers: 30,
  maxConcurrency: 10,
  maxDepth: 2,
  waggleThreshold: 0.68,
  waggleRecruitBatch: 3,
  maxRequestsPerDomain: 4,
  pageTimeoutMs: 4_000,
  defaultKind: "fact",
};

interface QueuedTask {
  url: string;
  depth: number;
}

/**
 * Swarm Research Forager Coordinator ("Forager Bees" + "Waggle Dance"):
 * Dispatches dozens of bounded ephemeral micro-agents concurrently, dynamically recruits
 * follow-up foragers toward high-yield citation veins, aborts barren branches early, and
 * pipes every returning candidate through the Rust Guard-Bee Quarantine Gate.
 */
export class ForagerCoordinator {
  private readonly fetcher: WebFetcher;
  private readonly searchProvider?: SearchProvider;
  private readonly config: ForagerSwarmConfig;

  constructor(opts: {
    fetcher: WebFetcher;
    searchProvider?: SearchProvider;
    config?: Partial<ForagerSwarmConfig>;
  }) {
    this.fetcher = opts.fetcher;
    this.searchProvider = opts.searchProvider;
    this.config = { ...DEFAULT_FORAGER_CONFIG, ...(opts.config ?? {}) };
  }

  async runSwarm(opts: {
    query: string;
    seedUrls?: string[];
    tags?: string[];
    hiveClient?: HiveClient;
  }): Promise<ForageSwarmResult> {
    const start = performance.now();
    const queryTokens = new Set(tokenize(opts.query));
    const extraTags = opts.tags ?? Array.from(queryTokens).slice(0, 4);

    // Reserve ~30% of the forager budget for Waggle Dance follow-up recruitment!
    const initialBudget = Math.max(1, Math.floor(this.config.maxForagers * 0.72));
    let seeds = opts.seedUrls ? [...opts.seedUrls] : [];
    if (seeds.length === 0 && this.searchProvider) {
      seeds = await this.searchProvider.search(opts.query, initialBudget);
    }

    const queue: QueuedTask[] = seeds.slice(0, initialBudget).map((url) => ({ url, depth: 0 }));
    const visited = new Set<string>(queue.map((q) => q.url));
    const domainCounts = new Map<string, number>();

    let foragersDispatched = 0;
    let pagesFetched = 0;
    let barrenBranchesAborted = 0;
    let inFlight = 0;
    const waiters: Array<() => void> = [];
    const wakeAll = (): void => {
      while (waiters.length > 0) {
        waiters.shift()?.();
      }
    };
    const waggleDances: WaggleEvent[] = [];
    const allCandidates: ForageCandidate[] = [];

    const runWorker = async (): Promise<void> => {
      while (true) {
        if (foragersDispatched >= this.config.maxForagers) {
          wakeAll();
          return;
        }
        const task = queue.shift();
        if (!task) {
          if (inFlight === 0) {
            wakeAll();
            return;
          }
          await new Promise<void>((resolve) => waiters.push(resolve));
          continue;
        }

        let domain = "unknown";
        try {
          domain = new URL(task.url).hostname;
        } catch {
          continue;
        }
        const dCount = domainCounts.get(domain) ?? 0;
        if (dCount >= this.config.maxRequestsPerDomain) {
          continue;
        }
        domainCounts.set(domain, dCount + 1);
        foragersDispatched++;
        inFlight++;

        try {
          const page = await this.fetcher.fetchPage(task.url, this.config.pageTimeoutMs);
          if (!page) continue;
          pagesFetched++;

          const out = extractForagerCandidates(
            page,
            queryTokens,
            this.config.defaultKind,
            extraTags
          );
          if (out.claims.length === 0) {
            barrenBranchesAborted++;
            continue;
          }
          allCandidates.push(...out.claims);

          // Waggle Dance: rich high-yield vein recruits follow-up foragers to primary citations!
          if (
            out.yieldScore >= this.config.waggleThreshold &&
            task.depth + 1 < this.config.maxDepth &&
            out.followUpLinks.length > 0
          ) {
            const recruited: string[] = [];
            for (const link of out.followUpLinks) {
              if (recruited.length >= this.config.waggleRecruitBatch) break;
              if (foragersDispatched + queue.length >= this.config.maxForagers) break;
              let linkDomain = "";
              try {
                linkDomain = new URL(link).hostname;
              } catch {
                continue;
              }
              if ((domainCounts.get(linkDomain) ?? 0) >= this.config.maxRequestsPerDomain) {
                continue;
              }
              if (!visited.has(link)) {
                visited.add(link);
                queue.unshift({ url: link, depth: task.depth + 1 }); // prioritize rich vein
                recruited.push(link);
              }
            }
            if (recruited.length > 0) {
              waggleDances.push({
                sourceUrl: out.url,
                sourceDomain: out.domain,
                yieldScore: out.yieldScore,
                recruitedUrls: recruited,
              });
              wakeAll();
            }
          }
        } finally {
          inFlight--;
          if (queue.length === 0 && inFlight === 0) {
            wakeAll();
          }
        }
      }
    };

    const workerCount = Math.min(this.config.maxConcurrency, Math.max(1, this.config.maxForagers));
    await Promise.all(Array.from({ length: workerCount }, () => runWorker()));

    // Pipe all gathered untrusted Temp candidates through Rust Guard-Bee Quarantine Gate
    let admissionReport;
    if (opts.hiveClient && allCandidates.length > 0) {
      admissionReport = await opts.hiveClient.admitForageBatch(allCandidates);
    }

    return {
      query: opts.query,
      foragersDispatched,
      pagesFetched,
      barrenBranchesAborted,
      waggleDances,
      candidatesExtracted: allCandidates.length,
      candidates: allCandidates,
      admissionReport,
      elapsedMs: performance.now() - start,
    };
  }
}
