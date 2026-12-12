import type { ForageAdmissionReport, ForageCandidate, MemoryKind } from "@hive-mind/sdk";

export interface WebPage {
  url: string;
  domain: string;
  title: string;
  bodyText: string;
  outboundLinks: string[];
  authorityHint?: number;
}

export interface WebFetcher {
  fetchPage(url: string, timeoutMs: number): Promise<WebPage | null>;
}

/** Pluggable search interface (drop in Brave / Tavily / Exa / Serper or MockWebNetwork). */
export interface SearchProvider {
  search(query: string, limit: number): Promise<string[]>;
}

export interface ForagerSwarmConfig {
  /** Maximum total ephemeral forager micro-agents dispatched for one research task. */
  maxForagers: number;
  /** Concurrent in-flight foragers. */
  maxConcurrency: number;
  /** Maximum link-follow depth (Waggle Dance follow-ups). */
  maxDepth: number;
  /** Yield threshold above which a forager performs a Waggle Dance to recruit follow-up bees. */
  waggleThreshold: number;
  /** Maximum extra follow-up foragers recruited per Waggle Dance. */
  waggleRecruitBatch: number;
  /** Per-domain politeness limit. */
  maxRequestsPerDomain: number;
  /** Timeout per fetched page in milliseconds. */
  pageTimeoutMs: number;
  /** Default memory kind assigned to extracted claims. */
  defaultKind: MemoryKind;
}

export interface WaggleEvent {
  sourceUrl: string;
  sourceDomain: string;
  yieldScore: number;
  recruitedUrls: string[];
}

export interface ForageSwarmResult {
  query: string;
  foragersDispatched: number;
  pagesFetched: number;
  barrenBranchesAborted: number;
  waggleDances: WaggleEvent[];
  candidatesExtracted: number;
  candidates: ForageCandidate[];
  admissionReport?: ForageAdmissionReport;
  elapsedMs: number;
}
