/**
 * End-to-End Stdio JSON-RPC 2.0 + CLI + SSRF Security QA for agent-search-mcp
 */
import assert from "node:assert/strict";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SERVER = path.join(ROOT, "server.mjs");
const CLI = path.join(ROOT, "cli.mjs");

async function runMcpSession() {
  const child = spawn(process.execPath, [SERVER], { stdio: ["pipe", "pipe", "pipe"] });
  const rl = readline.createInterface({ input: child.stdout });
  const pending = new Map();

  rl.on("line", line => {
    if (!line.trim()) return;
    const msg = JSON.parse(line);
    if (pending.has(msg.id)) {
      const resolve = pending.get(msg.id);
      pending.delete(msg.id);
      resolve(msg);
    }
  });

  const rpc = (id, method, params) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`RPC timeout for ${method}`)), 20000);
    pending.set(id, msg => { clearTimeout(timer); resolve(msg); });
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });

  try {
    // 1. initialize
    const init = await rpc(1, "initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "qa-harness", version: "1.0.0" }
    });
    assert.equal(init.result.serverInfo.name, "agent-search-mcp");
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
    console.log("PASS 1/6: MCP initialize handshake OK");

    // 2. tools/list
    const list = await rpc(2, "tools/list", {});
    const names = list.result.tools.map(t => t.name);
    assert.deepEqual(names, ["agent_readiness_audit", "agent_search_cascade", "estimate_markdown_tokens"]);
    console.log("PASS 2/6: MCP tools/list returned exact 3 tools:", names.join(", "));

    // 3. tools/call -> agent_readiness_audit (Cloudflare live)
    const auditRes = await rpc(3, "tools/call", {
      name: "agent_readiness_audit",
      arguments: { url: "https://blog.cloudflare.com/search-for-agents/" }
    });
    assert.ok(!auditRes.result.isError);
    const audit = JSON.parse(auditRes.result.content[0].text);
    assert.equal(audit.checks.well_known_search.present, true);
    assert.equal(audit.checks.well_known_search.supports_query_method, true);
    assert.equal(audit.checks.markdown_negotiation.supported, true);
    assert.ok(audit.score >= 70);
    console.log(`PASS 3/6: agent_readiness_audit live -> score=${audit.score}/${audit.grade}, QUERY=true, savings=${audit.token_savings_estimate.savings_percent}%`);

    // 4. tools/call -> agent_search_cascade (Cloudflare live)
    const searchRes = await rpc(4, "tools/call", {
      name: "agent_search_cascade",
      arguments: { url: "https://blog.cloudflare.com/search-for-agents/", query: "markdown for agents", max_chunks: 3 }
    });
    assert.ok(!searchRes.result.isError);
    const search = JSON.parse(searchRes.result.content[0].text);
    assert.equal(search.source_tier, "tier1_well_known_search");
    assert.ok(search.chunks.length >= 1 && search.total_estimated_tokens > 0);
    console.log(`PASS 4/6: agent_search_cascade live -> tier=${search.source_tier}, chunks=${search.chunks.length}, tokens=${search.total_estimated_tokens}`);

    // 5. tools/call -> estimate_markdown_tokens + SSRF block
    const tokRes = await rpc(5, "tools/call", {
      name: "estimate_markdown_tokens",
      arguments: { url: "https://danlopes18-ctrl.github.io/" }
    });
    assert.ok(!tokRes.result.isError);
    const tok = JSON.parse(tokRes.result.content[0].text);
    assert.ok(tok.html_bytes > tok.markdown_bytes && tok.savings_percent > 20);

    const ssrf1 = await rpc(6, "tools/call", {
      name: "agent_readiness_audit",
      arguments: { url: "http://169.254.169.254/latest/meta-data/" }
    });
    const ssrf2 = await rpc(7, "tools/call", {
      name: "agent_search_cascade",
      arguments: { url: "http://127.0.0.1:8080/", query: "secret" }
    });
    assert.equal(ssrf1.result.isError, true);
    assert.match(ssrf1.result.content[0].text, /SSRF blocked/i);
    assert.equal(ssrf2.result.isError, true);
    assert.match(ssrf2.result.content[0].text, /SSRF blocked/i);
    console.log(`PASS 5/6: estimate_markdown_tokens (${tok.savings_percent}% saved) + SSRF Shield blocked 169.254.169.254 & 127.0.0.1`);
  } finally {
    child.kill();
  }

  // 6. Direct CLI verification
  const cliOk = spawnSync(process.execPath, [CLI, "tokens", "https://danlopes18-ctrl.github.io/"], { encoding: "utf8" });
  assert.equal(cliOk.status, 0);
  const cliJson = JSON.parse(cliOk.stdout);
  assert.ok(cliJson.savings_percent > 20);

  const cliSsrf = spawnSync(process.execPath, [CLI, "audit", "http://127.0.0.1"], { encoding: "utf8" });
  assert.equal(cliSsrf.status, 2);
  assert.match(cliSsrf.stderr, /SSRF blocked/i);
  console.log("PASS 6/6: Direct cli.mjs verified (tokens + SSRF exit 2)");
  console.log("\nALL_6_AGENT_SEARCH_MCP_QA_TESTS_PASSED!");
}

await runMcpSession();
