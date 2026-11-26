/**
 * Cascade Discovery Engine for Cloudflare Search for Agents & AI-Readiness (Zero Deps · Node.js 22+)
 * Exposes:
 *   - agentReadinessAudit(url)
 *   - agentSearchCascade(url, query, { max_chunks, max_chars })
 *   - estimateMarkdownTokens(url)
 */
import { assertSafeHost, normalizeAndValidateUrl, safeFetch } from "./ssrf.mjs";

const AI_BOTS = ["GPTBot", "ClaudeBot", "PerplexityBot", "OAI-SearchBot", "Google-Extended", "CCBot"];
const STOPWORDS = new Set([
  "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
  "have", "has", "had", "not", "but", "you", "your", "into", "about", "what",
  "when", "where", "how", "why", "can", "all", "any", "our", "out", "use", "using"
]);

function decodeEntities(s) {
  return String(s || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&nbsp;/g, " ")
    .replace(/&#x([0-9a-fA-F]+);/gi, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)));
}

function stripTags(html) {
  return decodeEntities(String(html || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
}

export function estimateTokens(text) {
  const s = String(text || "");
  return s ? Math.ceil(s.length / 4) : 0;
}

export function htmlToCleanMarkdown(html, baseUrl) {
  const raw = String(html || "");
  const title = stripTags((raw.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || "");
  const mainMatch = raw.match(/<(main|article)[^>]*>([\s\S]*?)<\/\1>/i);
  let body = mainMatch ? mainMatch[2] : (raw.match(/<body[^>]*>([\s\S]*?)<\/body>/i)?.[1] || raw);

  body = body
    .replace(/<(script|style|noscript|svg|iframe|nav|footer|aside|template)[^>]*>[\s\S]*?<\/\1>/gi, "\n")
    .replace(/<!--[\s\S]*?-->/g, "");

  let md = body
    .replace(/<pre[^>]*><code[^>]*>([\s\S]*?)<\/code><\/pre>/gi, (_, c) => `\n\`\`\`\n${decodeEntities(c.replace(/<[^>]+>/g, "")).trim()}\n\`\`\`\n`)
    .replace(/<h1[^>]*>([\s\S]*?)<\/h1>/gi, (_, x) => `\n# ${stripTags(x)}\n`)
    .replace(/<h2[^>]*>([\s\S]*?)<\/h2>/gi, (_, x) => `\n## ${stripTags(x)}\n`)
    .replace(/<h3[^>]*>([\s\S]*?)<\/h3>/gi, (_, x) => `\n### ${stripTags(x)}\n`)
    .replace(/<h4[^>]*>([\s\S]*?)<\/h4>/gi, (_, x) => `\n#### ${stripTags(x)}\n`)
    .replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, (_, x) => `- ${stripTags(x)}\n`)
    .replace(/<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_, href, txt) => {
      const label = stripTags(txt);
      if (!label || href.startsWith("javascript:")) return label;
      try { return `[${label}](${new URL(href, baseUrl).toString()})`; } catch { return label; }
    })
    .replace(/<code[^>]*>([\s\S]*?)<\/code>/gi, (_, x) => `\`${stripTags(x)}\``)
    .replace(/<(p|div|section|br|tr)[^>]*>/gi, "\n")
    .replace(/<[^>]+>/g, "");

  md = decodeEntities(md)
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  return { title, markdown: md };
}

function extractMeta(html, name) {
  const esc = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const r1 = new RegExp(`<meta[^>]+name=["']${esc}["'][^>]+content=["']([^"']+)["']`, "i");
  const r2 = new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+name=["']${esc}["']`, "i");
  const m = String(html || "").match(r1) || String(html || "").match(r2);
  return m ? decodeEntities(m[1]).trim() : null;
}

function parseFrontmatterAgent(md) {
  const m = String(md || "").match(/^---\r?\n([\s\S]{1,4000}?)\r?\n---/);
  if (!m || !/(?:^|\n)agent\s*:/i.test(m[1])) return null;
  const fm = m[1];
  return {
    endpoint: (fm.match(/^\s+endpoint:\s*["']?([^"'\r\n]+)["']?/m) || [])[1]?.trim() || null,
    method: (fm.match(/^\s+method:\s*["']?([^"'\r\n]+)["']?/m) || [])[1]?.trim() || null,
    instructions: (fm.match(/^\s+instructions:\s*["']?([^"'\r\n]+)["']?/m) || [])[1]?.trim() || null
  };
}

function parseRobotsAiBots(robotsTxt) {
  const sitemaps = [];
  const groups = [];
  let agents = [];
  let rules = [];
  let sawRule = false;
  const flush = () => {
    if (agents.length > 0) groups.push({ agents, rules });
    agents = [];
    rules = [];
    sawRule = false;
  };
  for (const rawLine of String(robotsTxt || "").split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const k = line.slice(0, idx).trim().toLowerCase();
    const v = line.slice(idx + 1).trim();
    if (k === "sitemap" && v) sitemaps.push(v);
    else if (k === "user-agent" && v) {
      if (sawRule) flush();
      agents.push(v.toLowerCase());
    } else if ((k === "disallow" || k === "allow") && agents.length > 0) {
      sawRule = true;
      rules.push({ type: k, path: v });
    }
  }
  flush();

  const evalRules = list => {
    const rootAllow = list.some(r => r.type === "allow" && r.path === "/");
    const rootDisallow = list.some(r => r.type === "disallow" && r.path === "/");
    const emptyDisallow = list.some(r => r.type === "disallow" && r.path === "");
    const subDisallow = list.some(r => r.type === "disallow" && r.path.length > 1);
    if (rootDisallow && !rootAllow) return "blocked";
    if (rootAllow || emptyDisallow) return "allowed";
    if (subDisallow) return "partial";
    return "unspecified";
  };

  const wild = groups.filter(g => g.agents.includes("*")).flatMap(g => g.rules);
  const bots = {};
  const blocked = [];
  for (const bot of AI_BOTS) {
    const spec = groups.filter(g => g.agents.includes(bot.toLowerCase())).flatMap(g => g.rules);
    let policy;
    if (spec.length > 0) policy = evalRules(spec);
    else if (wild.length > 0) {
      const wp = evalRules(wild);
      policy = wp === "blocked" ? "blocked_by_wildcard" : wp === "partial" ? "partial_by_wildcard" : "allowed_default";
    } else policy = "unspecified";
    bots[bot] = policy;
    if (policy === "blocked" || policy === "blocked_by_wildcard") blocked.push(bot);
  }
  return { bots, blocked, sitemaps: [...new Set(sitemaps)] };
}

function tokenize(text) {
  const raw = String(text || "").toLowerCase().replace(/[^a-z0-9\u00c0-\u024f]+/g, " ").trim().split(/\s+/).filter(w => w.length >= 2);
  const filtered = raw.filter(w => !STOPWORDS.has(w));
  return filtered.length > 0 ? filtered : raw;
}

export function chunkMarkdown(md, maxChars = 1200) {
  const clean = String(md || "").replace(/^---\r?\n[\s\S]{1,4000}?\r?\n---\r?\n?/, "").trim();
  if (!clean) return [];
  const lines = clean.split(/\r?\n/);
  const sections = [];
  let heading = "Introduction";
  let buf = [];
  const flush = () => {
    const t = buf.join("\n").trim();
    if (t) sections.push({ heading, text: t });
    buf = [];
  };
  for (const l of lines) {
    const hm = l.match(/^#{1,4}\s+(.+)$/);
    if (hm) { flush(); heading = hm[1].trim().slice(0, 160); }
    else buf.push(l);
  }
  flush();

  const chunks = [];
  for (const sec of sections) {
    if (sec.text.length <= maxChars) {
      chunks.push({ heading: sec.heading, text: sec.text, idx: chunks.length });
    } else {
      for (let i = 0; i < sec.text.length; i += maxChars) {
        chunks.push({ heading: sec.heading, text: sec.text.slice(i, i + maxChars).trim(), idx: chunks.length });
      }
    }
  }
  return chunks.filter(c => c.text.length >= 20 || chunks.length === 1);
}

export function rankChunksBM25(chunks, query, maxChunks = 5) {
  if (!chunks.length) return [];
  const qTerms = tokenize(query);
  const qLower = String(query || "").trim().toLowerCase();
  const docs = chunks.map(c => {
    const toks = tokenize(`${c.heading} ${c.text}`);
    const tf = new Map();
    for (const t of toks) tf.set(t, (tf.get(t) || 0) + 1);
    return { ...c, len: Math.max(1, toks.length), tf, hLow: c.heading.toLowerCase(), tLow: c.text.toLowerCase() };
  });
  const N = docs.length;
  const avgdl = docs.reduce((s, d) => s + d.len, 0) / Math.max(1, N);
  const df = new Map();
  for (const t of new Set(qTerms)) {
    let n = 0;
    for (const d of docs) if (d.tf.has(t)) n++;
    df.set(t, n);
  }
  const scored = docs.map(d => {
    let score = 0;
    for (const t of qTerms) {
      const f = d.tf.get(t) || 0;
      if (!f) continue;
      const nq = df.get(t) || 0;
      const idf = Math.log(1 + (N - nq + 0.5) / (nq + 0.5));
      score += idf * ((f * 2.5) / (f + 1.5 * (0.25 + 0.75 * (d.len / avgdl))));
      if (d.hLow.includes(t)) score += 1.25;
    }
    if (qLower.length >= 3 && (d.hLow.includes(qLower) || d.tLow.includes(qLower))) score += 2.5;
    return { heading: d.heading, text: d.text, score: Number(score.toFixed(4)), idx: d.idx };
  });
  scored.sort((a, b) => (b.score - a.score) || (a.idx - b.idx));
  return scored.slice(0, maxChunks).map((c, i) => ({
    rank: i + 1,
    score: c.score,
    heading: c.heading,
    text: c.text,
    estimated_tokens: estimateTokens(c.text)
  }));
}

function parseWellKnownResults(body, contentType, query, maxChunks, maxChars) {
  const ct = String(contentType || "").toLowerCase();
  const trimmed = String(body || "").trim();
  if (!trimmed) return [];
  if (ct.includes("application/json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const j = JSON.parse(trimmed);
      const list = Array.isArray(j) ? j : (j.results || j.hits || j.items || []);
      if (Array.isArray(list) && list.length > 0) {
        return list.slice(0, maxChunks).map((it, i) => {
          const text = String(it.text || it.content || it.snippet || it.markdown || JSON.stringify(it)).slice(0, maxChars);
          return {
            rank: i + 1,
            score: typeof it.score === "number" ? Number(it.score.toFixed(4)) : Number((1 / (i + 1)).toFixed(4)),
            heading: String(it.title || it.heading || it.url || `Result ${i + 1}`).slice(0, 180),
            text,
            estimated_tokens: estimateTokens(text)
          };
        });
      }
    } catch {}
  }
  const cfBlocks = trimmed.split(/\n(?=##\s+\S+)/);
  const parsedCf = [];
  for (const blk of cfBlocks) {
    const m = blk.match(/^##\s+(.+?)(?:\s+\(score:\s*([0-9.]+)\))?\s*\r?\n([\s\S]+)$/);
    if (!m) continue;
    const text = m[3].replace(/^---\r?\n[\s\S]{1,1500}?\r?\n---\r?\n?/, "").replace(/\n---\s*$/, "").trim().slice(0, maxChars);
    if (text.length >= 15) parsedCf.push({ heading: m[1].trim().slice(0, 200), nativeScore: m[2] ? Number(m[2]) : null, text });
  }
  if (parsedCf.length > 0) {
    return parsedCf.slice(0, maxChunks).map((c, i) => ({
      rank: i + 1,
      score: c.nativeScore !== null ? Number(c.nativeScore.toFixed(4)) : Number((1 / (i + 1)).toFixed(4)),
      heading: c.heading,
      text: c.text,
      estimated_tokens: estimateTokens(c.text)
    }));
  }
  return rankChunksBM25(chunkMarkdown(trimmed, maxChars), query, maxChunks);
}

// TOOL 1: agent_readiness_audit
export async function agentReadinessAudit(rawUrl) {
  const t0 = Date.now();
  const parsed = normalizeAndValidateUrl(rawUrl);
  await assertSafeHost(parsed.hostname);
  const origin = parsed.origin;
  const targetUrl = parsed.toString();

  const [htmlRes, mdRes, wkGetRes, wkOptRes, llmsRes, llmsFullRes, robotsRes, sitemapRes] = await Promise.all([
    safeFetch(targetUrl, { timeoutMs: 10000, headers: { Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8" } }),
    safeFetch(targetUrl, { timeoutMs: 9000, headers: { Accept: "text/markdown, text/plain;q=0.9, text/html;q=0.5" } }).catch(() => null),
    safeFetch(`${origin}/.well-known/search`, { timeoutMs: 6000, maxBytes: 128_000, headers: { Accept: "application/json, text/markdown, text/plain;q=0.9" } }).catch(() => null),
    safeFetch(`${origin}/.well-known/search`, { method: "OPTIONS", timeoutMs: 5000, maxBytes: 16_000 }).catch(() => null),
    safeFetch(`${origin}/llms.txt`, { timeoutMs: 5000, maxBytes: 256_000 }).catch(() => null),
    safeFetch(`${origin}/llms-full.txt`, { timeoutMs: 5000, maxBytes: 256_000 }).catch(() => null),
    safeFetch(`${origin}/robots.txt`, { timeoutMs: 5000, maxBytes: 128_000 }).catch(() => null),
    safeFetch(`${origin}/sitemap.xml`, { method: "HEAD", timeoutMs: 5000 }).catch(() => null)
  ]);

  if (htmlRes.status >= 400) throw new Error(`Target returned HTTP ${htmlRes.status}`);

  const html = htmlRes.text || "";
  const htmlHeaders = htmlRes.headers || {};
  const mdCt = mdRes?.headers?.["content-type"] || "";
  const mdSupported = Boolean(mdRes && mdRes.status === 200 && /text\/markdown/i.test(mdCt));
  const varyHeader = mdRes?.headers?.["vary"] || htmlHeaders["vary"] || "";
  const varyIncludesAccept = /\baccept\b/i.test(varyHeader);
  const xMdTokensRaw = mdRes?.headers?.["x-markdown-tokens"] || htmlHeaders["x-markdown-tokens"] || null;
  const xMarkdownTokens = xMdTokensRaw && /^\d+$/.test(xMdTokensRaw.trim()) ? Number(xMdTokensRaw.trim()) : null;

  const fmAgent = mdSupported ? parseFrontmatterAgent(mdRes.text || "") : null;
  const agentEndpoint = extractMeta(html, "agent:endpoint") || fmAgent?.endpoint || null;
  const agentMethod = extractMeta(html, "agent:method") || fmAgent?.method || null;
  const hasLinkRelSearch = /<link\b[^>]*rel=["'][^"']*\bsearch\b[^"']*["'][^>]*>/i.test(html);

  const allowHeader = wkOptRes?.headers?.["allow"] || wkGetRes?.headers?.["allow"] || "";
  const allowedMethods = allowHeader ? allowHeader.split(",").map(s => s.trim().toUpperCase()).filter(Boolean) : [];
  const wkBody = (wkGetRes?.text || "").trim();
  const isCfPrompt = wkGetRes?.status === 400 && /missing\s+query|parameter|\?q=/i.test(wkBody);
  const isWk200 = wkGetRes?.status === 200 && !/<html[\s>]/i.test(wkBody.slice(0, 600)) && wkBody.length > 5;
  const isWkAllow = allowedMethods.includes("QUERY") || (wkOptRes?.status === 405 && /query/i.test(wkOptRes?.text || ""));
  const wellKnownPresent = Boolean(isCfPrompt || isWk200 || isWkAllow);
  const supportsQueryMethod = allowedMethods.includes("QUERY") || /QUERY/.test(wkOptRes?.text || "");

  const hasLlmsTxt = Boolean(llmsRes && llmsRes.status === 200 && (llmsRes.text || "").trim().length > 20 && !/<html[\s>]/i.test((llmsRes.text || "").slice(0, 600)));
  const hasLlmsFullTxt = Boolean(llmsFullRes && llmsFullRes.status === 200 && (llmsFullRes.text || "").trim().length > 20 && !/<html[\s>]/i.test((llmsFullRes.text || "").slice(0, 600)));
  const hasRobotsTxt = Boolean(robotsRes && robotsRes.status === 200 && !/<html[\s>]/i.test((robotsRes.text || "").slice(0, 400)));
  const robots = parseRobotsAiBots(hasRobotsTxt ? robotsRes.text : "");
  const hasSitemapXml = Boolean((sitemapRes && sitemapRes.status >= 200 && sitemapRes.status < 400) || robots.sitemaps.length > 0);

  const effectiveMd = mdSupported ? (mdRes.text || "") : htmlToCleanMarkdown(html, htmlRes.finalUrl).markdown;
  const htmlBytes = htmlRes.byteLength || Buffer.byteLength(html, "utf8");
  const mdBytes = mdSupported ? (mdRes.byteLength || Buffer.byteLength(effectiveMd, "utf8")) : Buffer.byteLength(effectiveMd, "utf8");
  const htmlTokens = estimateTokens(html);
  const mdTokens = xMarkdownTokens ?? estimateTokens(effectiveMd);
  const tokensSaved = Math.max(0, htmlTokens - mdTokens);
  const savingsPercent = htmlBytes > 0 ? Number(((Math.max(0, htmlBytes - mdBytes) / htmlBytes) * 100).toFixed(1)) : 0;

  let score = 0;
  if (wellKnownPresent) score += 25;
  if (supportsQueryMethod) score += 5;
  if (agentEndpoint || hasLinkRelSearch) score += 10;
  if (mdSupported) score += 25;
  if (mdSupported && (varyIncludesAccept || xMarkdownTokens !== null)) score += 5;
  if (hasLlmsTxt) score += 15;
  if (hasLlmsFullTxt) score += 5;
  if (robots.blocked.length === 0) score += 5;
  if (hasSitemapXml) score += 5;
  score = Math.min(100, Math.max(0, score));
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 75 ? "B+" : score >= 65 ? "B" : score >= 50 ? "C" : score >= 35 ? "D" : "F";

  const onCloudflare = Boolean(htmlHeaders["cf-ray"] || /cloudflare/i.test(htmlHeaders["server"] || ""));
  const hasRateLimit = Boolean(htmlHeaders["ratelimit-limit"] || htmlHeaders["x-ratelimit-limit"]);
  const overageRisk = wellKnownPresent && onCloudflare && !hasRateLimit ? "high" : (wellKnownPresent ? "medium" : "low");

  const recommendations = [];
  if (!wellKnownPresent) recommendations.push("Deploy /.well-known/search with GET ?q= and RFC 10008 HTTP QUERY support.");
  if (!agentEndpoint && !hasLinkRelSearch) recommendations.push(`Add <meta name="agent:endpoint" content="${origin}/.well-known/search?q={query}"> to HTML <head>.`);
  if (!mdSupported) recommendations.push(`Serve Content-Type: text/markdown on Accept: text/markdown with Vary: Accept (~${savingsPercent}% smaller payload).`);
  if (!hasLlmsTxt) recommendations.push("Publish /llms.txt for Tier 3 Cascade Discovery.");
  if (robots.blocked.length > 0) recommendations.push(`Review /robots.txt blocks for: ${robots.blocked.join(", ")}.`);
  if (overageRisk === "high") recommendations.push("Add Cloudflare WAF Rate Limiting & Edge Cache API on /.well-known/search to prevent $0.75/1k semantic search overages.");

  return {
    url: htmlRes.finalUrl,
    score,
    grade,
    checks: {
      well_known_search: {
        present: wellKnownPresent,
        url: `${origin}/.well-known/search`,
        supports_query_method: supportsQueryMethod,
        allowed_methods: allowedMethods
      },
      html_discovery: {
        agent_endpoint: agentEndpoint,
        agent_method: agentMethod,
        has_link_rel_search: hasLinkRelSearch
      },
      markdown_negotiation: {
        supported: mdSupported,
        content_type: mdCt || null,
        vary_includes_accept: varyIncludesAccept,
        x_markdown_tokens: xMarkdownTokens
      },
      llms_txt: {
        has_llms_txt: hasLlmsTxt,
        has_llms_full_txt: hasLlmsFullTxt
      },
      robots_and_sitemap: {
        has_robots_txt: hasRobotsTxt,
        has_sitemap_xml: hasSitemapXml,
        ai_bots: robots.bots,
        blocked_bots: robots.blocked
      }
    },
    token_savings_estimate: {
      source: mdSupported ? "native_markdown_negotiation" : "html_to_markdown_simulation",
      html_bytes: htmlBytes,
      html_estimated_tokens: htmlTokens,
      markdown_bytes: mdBytes,
      markdown_estimated_tokens: mdTokens,
      tokens_saved: tokensSaved,
      savings_percent: savingsPercent
    },
    cloudflare_overage_risk: {
      detected_cloudflare_edge: onCloudflare,
      risk_level: overageRisk,
      semantic_query_overage_usd_per_1k: 0.75,
      free_indexing_pages_per_day: 500
    },
    recommendations,
    elapsed_ms: Date.now() - t0
  };
}

// TOOL 2: agent_search_cascade
export async function agentSearchCascade(rawUrl, rawQuery, opts = {}) {
  const t0 = Date.now();
  const parsed = normalizeAndValidateUrl(rawUrl);
  await assertSafeHost(parsed.hostname);
  const query = String(rawQuery || "").trim();
  if (!query) throw new Error("Missing required 'query' argument.");

  const maxChunks = Math.max(1, Math.min(15, Number(opts.max_chunks ?? opts.maxChunks) || 5));
  const maxChars = Math.max(200, Math.min(4000, Number(opts.max_chars ?? opts.maxChars) || 1200));
  const origin = parsed.origin;
  const targetUrl = parsed.toString();

  const [pageRes, wkRes] = await Promise.all([
    safeFetch(targetUrl, { timeoutMs: 10000, headers: { Accept: "text/markdown, text/html;q=0.9,*/*;q=0.8" } }),
    safeFetch(`${origin}/.well-known/search?q=${encodeURIComponent(query)}`, {
      timeoutMs: 7000,
      maxBytes: 512_000,
      headers: { Accept: "text/markdown, application/json, text/plain;q=0.9" }
    }).catch(() => null)
  ]);

  if (pageRes.status >= 400) throw new Error(`Target returned HTTP ${pageRes.status}`);

  const pageCt = (pageRes.headers["content-type"] || "").toLowerCase();
  const pageIsMd = pageRes.status === 200 && pageCt.includes("text/markdown");
  const pageBody = pageRes.text || "";
  const fmAgent = pageIsMd ? parseFrontmatterAgent(pageBody) : null;
  const agentEndpoint = fmAgent?.endpoint || (!pageIsMd ? extractMeta(pageBody, "agent:endpoint") : null);

  const discovered = {
    well_known_search: null,
    agent_endpoint: agentEndpoint,
    markdown_negotiation: pageIsMd,
    llms_txt: null
  };

  // Tier 1: /.well-known/search
  if (wkRes && wkRes.status === 200 && !/<html[\s>]/i.test((wkRes.text || "").slice(0, 600)) && (wkRes.text || "").trim().length > 20) {
    discovered.well_known_search = `${origin}/.well-known/search`;
    const chunks = parseWellKnownResults(wkRes.text, wkRes.headers["content-type"], query, maxChunks, maxChars);
    if (chunks.length > 0) {
      return {
        url: pageRes.finalUrl,
        query,
        source_tier: "tier1_well_known_search",
        discovered_endpoints: discovered,
        chunks,
        total_estimated_tokens: chunks.reduce((s, c) => s + c.estimated_tokens, 0),
        elapsed_ms: Date.now() - t0
      };
    }
  }

  // Tier 2: Accept: text/markdown
  if (pageIsMd) {
    const chunks = rankChunksBM25(chunkMarkdown(pageBody, maxChars), query, maxChunks);
    if (chunks.length > 0) {
      return {
        url: pageRes.finalUrl,
        query,
        source_tier: "tier2_markdown_negotiation",
        discovered_endpoints: discovered,
        chunks,
        total_estimated_tokens: chunks.reduce((s, c) => s + c.estimated_tokens, 0),
        elapsed_ms: Date.now() - t0
      };
    }
  }

  // Tier 3: /llms.txt
  const llmsRes = await safeFetch(`${origin}/llms.txt`, { timeoutMs: 5000, maxBytes: 256_000 }).catch(() => null);
  if (llmsRes && llmsRes.status === 200 && (llmsRes.text || "").trim().length > 20 && !/<html[\s>]/i.test((llmsRes.text || "").slice(0, 600))) {
    discovered.llms_txt = `${origin}/llms.txt`;
    const chunks = rankChunksBM25(chunkMarkdown(llmsRes.text, maxChars), query, maxChunks);
    if (chunks.length > 0 && (chunks[0].score > 0 || parsed.pathname === "/")) {
      return {
        url: pageRes.finalUrl,
        query,
        source_tier: "tier3_llms_txt",
        discovered_endpoints: discovered,
        chunks,
        total_estimated_tokens: chunks.reduce((s, c) => s + c.estimated_tokens, 0),
        elapsed_ms: Date.now() - t0
      };
    }
  }

  // Tier 4: Edge HTML -> Clean Markdown + BM25
  const { markdown } = htmlToCleanMarkdown(pageBody, pageRes.finalUrl);
  const chunks = rankChunksBM25(chunkMarkdown(markdown, maxChars), query, maxChunks);
  return {
    url: pageRes.finalUrl,
    query,
    source_tier: "tier4_edge_html_to_markdown",
    discovered_endpoints: discovered,
    chunks,
    total_estimated_tokens: chunks.reduce((s, c) => s + c.estimated_tokens, 0),
    elapsed_ms: Date.now() - t0
  };
}

// TOOL 3: estimate_markdown_tokens
export async function estimateMarkdownTokens(rawUrl) {
  const t0 = Date.now();
  const parsed = normalizeAndValidateUrl(rawUrl);
  await assertSafeHost(parsed.hostname);
  const targetUrl = parsed.toString();

  const [htmlRes, mdRes] = await Promise.all([
    safeFetch(targetUrl, { timeoutMs: 10000, headers: { Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8" } }),
    safeFetch(targetUrl, { timeoutMs: 9000, headers: { Accept: "text/markdown, text/plain;q=0.9, text/html;q=0.5" } }).catch(() => null)
  ]);
  if (htmlRes.status >= 400) throw new Error(`Target returned HTTP ${htmlRes.status}`);

  const html = htmlRes.text || "";
  const mdCt = mdRes?.headers?.["content-type"] || "";
  const nativeMd = Boolean(mdRes && mdRes.status === 200 && /text\/markdown/i.test(mdCt));
  const xMdTokensRaw = mdRes?.headers?.["x-markdown-tokens"] || null;
  const xMarkdownTokens = xMdTokensRaw && /^\d+$/.test(xMdTokensRaw.trim()) ? Number(xMdTokensRaw.trim()) : null;

  const effectiveMd = nativeMd ? (mdRes.text || "") : htmlToCleanMarkdown(html, htmlRes.finalUrl).markdown;
  const htmlBytes = htmlRes.byteLength || Buffer.byteLength(html, "utf8");
  const mdBytes = nativeMd ? (mdRes.byteLength || Buffer.byteLength(effectiveMd, "utf8")) : Buffer.byteLength(effectiveMd, "utf8");
  const htmlTokens = estimateTokens(html);
  const mdTokens = xMarkdownTokens ?? estimateTokens(effectiveMd);
  const tokensSaved = Math.max(0, htmlTokens - mdTokens);
  const savingsPercent = htmlBytes > 0 ? Number(((Math.max(0, htmlBytes - mdBytes) / htmlBytes) * 100).toFixed(1)) : 0;

  return {
    url: htmlRes.finalUrl,
    native_markdown_supported: nativeMd,
    x_markdown_tokens_header: xMarkdownTokens,
    html_bytes: htmlBytes,
    html_estimated_tokens: htmlTokens,
    markdown_bytes: mdBytes,
    markdown_estimated_tokens: mdTokens,
    bytes_saved: Math.max(0, htmlBytes - mdBytes),
    tokens_saved: tokensSaved,
    savings_percent: savingsPercent,
    estimated_usd_saved_per_10k_fetches_at_3_per_1m_tokens: Number((((tokensSaved * 10000) / 1_000_000) * 3.0).toFixed(2)),
    markdown_preview: effectiveMd.slice(0, 600),
    elapsed_ms: Date.now() - t0
  };
}
