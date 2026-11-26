#!/usr/bin/env node
/**
 * agent-search-mcp Direct CLI (Zero Dependencies · Node.js 22+)
 * Usage:
 *   node cli.mjs audit <url>
 *   node cli.mjs search <url> "<query>" [--max-chunks 5] [--max-chars 1200]
 *   node cli.mjs tokens <url>
 */
import { agentReadinessAudit, agentSearchCascade, estimateMarkdownTokens } from "./lib/cascade.mjs";

function usage() {
  console.error([
    "Usage:",
    "  node cli.mjs audit <url>",
    "  node cli.mjs search <url> <query> [--max-chunks 5] [--max-chars 1200]",
    "  node cli.mjs tokens <url>"
  ].join("\n"));
  process.exit(1);
}

const args = process.argv.slice(2);
const cmd = args[0];
if (!cmd) usage();

function readFlag(flag, fallback) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) {
    return Number(args[idx + 1]);
  }
  return fallback;
}

try {
  if (cmd === "audit") {
    if (!args[1]) usage();
    const res = await agentReadinessAudit(args[1]);
    console.log(JSON.stringify(res, null, 2));
  } else if (cmd === "search") {
    if (!args[1] || !args[2]) usage();
    const res = await agentSearchCascade(args[1], args[2], {
      max_chunks: readFlag("--max-chunks", 5),
      max_chars: readFlag("--max-chars", 1200)
    });
    console.log(JSON.stringify(res, null, 2));
  } else if (cmd === "tokens") {
    if (!args[1]) usage();
    const res = await estimateMarkdownTokens(args[1]);
    console.log(JSON.stringify(res, null, 2));
  } else {
    usage();
  }
} catch (err) {
  console.error(JSON.stringify({ error: err?.message || String(err) }, null, 2));
  process.exit(2);
}
