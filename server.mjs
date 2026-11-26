#!/usr/bin/env node
/**
 * agent-search-mcp — Zero-Dependency MCP Server for Cloudflare Search for Agents & Cascade Discovery
 * Transport: stdio JSON-RPC 2.0 (NDJSON) · Works with Claude Desktop, Claude Code, Cursor, Windsurf, Antigravity
 * Security: DNS-verified SSRF Shield (blocks localhost, RFC1918, 169.254.169.254, ::1, non-HTTP schemes, bad redirects)
 */
import readline from "node:readline";
import { agentReadinessAudit, agentSearchCascade, estimateMarkdownTokens } from "./lib/cascade.mjs";

const SERVER_INFO = { name: "agent-search-mcp", version: "1.0.0" };

const TOOLS = [
  {
    name: "agent_readiness_audit",
    description: "Audit any website for Cloudflare Search for Agents (/.well-known/search, RFC 10008 HTTP QUERY), <meta name=\"agent:endpoint\">, Accept: text/markdown token savings, /llms.txt, robots.txt AI crawler policies, and Cloudflare $0.75/1k overage risk. Returns 0-100 score, grade (A+-F), and prioritized recommendations.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target public website URL (e.g., https://blog.cloudflare.com/search-for-agents/)" }
      },
      required: ["url"]
    }
  },
  {
    name: "agent_search_cascade",
    description: "Run 4-Tier Cascade Discovery search on any website: Tier 1 /.well-known/search -> Tier 2 Accept: text/markdown -> Tier 3 /llms.txt -> Tier 4 Edge HTML-to-Markdown + deterministic BM25 chunk ranking. Guarantees clean ranked chunks on 100% of websites.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target public website URL" },
        query: { type: "string", description: "Natural-language or keyword search query" },
        max_chunks: { type: "integer", description: "Max chunks to return (1-15, default 5)" },
        max_chars: { type: "integer", description: "Max characters per chunk (200-4000, default 1200)" }
      },
      required: ["url", "query"]
    }
  },
  {
    name: "estimate_markdown_tokens",
    description: "Compare raw HTML vs native Accept: text/markdown (or clean HTML-to-Markdown conversion) for any URL, estimating exact byte/token savings and LLM input cost reduction per 10,000 agent fetches.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target public website URL" }
      },
      required: ["url"]
    }
  }
];

async function handleToolCall(name, args = {}) {
  if (name === "agent_readiness_audit") {
    return await agentReadinessAudit(args.url);
  }
  if (name === "agent_search_cascade") {
    return await agentSearchCascade(args.url, args.query, {
      max_chunks: args.max_chunks,
      max_chars: args.max_chars
    });
  }
  if (name === "estimate_markdown_tokens") {
    return await estimateMarkdownTokens(args.url);
  }
  throw new Error(`Unknown tool: ${name}`);
}

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", async line => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
    return;
  }

  const { id, method, params } = req;
  if (method === "notifications/initialized" || id === undefined) return;

  try {
    if (method === "initialize") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO
        }
      });
    } else if (method === "tools/list") {
      send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
    } else if (method === "tools/call") {
      const data = await handleToolCall(params?.name, params?.arguments || {});
      send({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] }
      });
    } else if (method === "ping") {
      send({ jsonrpc: "2.0", id, result: {} });
    } else {
      send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
    }
  } catch (err) {
    send({
      jsonrpc: "2.0",
      id,
      result: { isError: true, content: [{ type: "text", text: `Error: ${err?.message || err}` }] }
    });
  }
});
