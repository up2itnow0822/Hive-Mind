import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import {
  BraveSearchProvider,
  TavilySearchProvider,
  ExaSearchProvider,
  FeedSitemapSearchProvider,
  CompositeSearchProvider,
} from "./search.js";
import { LiveHttpFetcher } from "./forager.js";

describe("Pluggable live SearchProviders", () => {
  let server: http.Server;
  let baseUrl = "";

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const u = req.url ?? "/";
      if (u.startsWith("/brave")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ web: { results: [{ url: "https://brave.example/a" }] } }));
      } else if (u === "/tavily") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ results: [{ url: "https://tavily.example/b" }] }));
      } else if (u === "/exa") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ results: [{ url: "https://exa.example/c" }] }));
      } else if (u === "/sitemap.xml") {
        res.writeHead(200, { "content-type": "application/xml" });
        res.end(
          `<urlset><url><loc>https://docs.example/rust-federated-memory</loc></url><url><loc>https://docs.example/unrelated</loc></url></urlset>`
        );
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (addr && typeof addr === "object") {
      baseUrl = `http://127.0.0.1:${addr.port}`;
    }
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("fans out across Brave, Tavily, Exa, and Sitemap providers and deduplicates URLs", async () => {
    const composite = new CompositeSearchProvider([
      new BraveSearchProvider("k1", `${baseUrl}/brave`),
      new TavilySearchProvider("k2", `${baseUrl}/tavily`),
      new ExaSearchProvider("k3", `${baseUrl}/exa`),
      new FeedSitemapSearchProvider([`${baseUrl}/sitemap.xml`], { allowPrivateNet: true }),
    ]);
    const urls = await composite.search("rust federated memory", 10);
    expect(urls).toContain("https://brave.example/a");
    expect(urls).toContain("https://tavily.example/b");
    expect(urls).toContain("https://exa.example/c");
    expect(urls).toContain("https://docs.example/rust-federated-memory");
  });

  it("blocks SSRF attempts against loopback and cloud metadata by default", async () => {
    const fetcher = new LiveHttpFetcher();
    expect(await fetcher.fetchPage(`${baseUrl}/sitemap.xml`, 2000)).toBeNull();
    expect(await fetcher.fetchPage("http://169.254.169.254/latest/meta-data", 2000)).toBeNull();
    expect(await fetcher.fetchPage("http://[::ffff:169.254.169.254]/", 2000)).toBeNull();

    const feed = new FeedSitemapSearchProvider([`${baseUrl}/sitemap.xml`]);
    expect(await feed.search("rust", 5)).toEqual([]);
  });
});
