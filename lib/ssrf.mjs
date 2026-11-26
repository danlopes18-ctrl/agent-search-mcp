/**
 * DNS-Verified SSRF Shield + Safe Fetch (Zero External Dependencies · Node.js 22+)
 * Blocks localhost, 127.0.0.0/8, 169.254.169.254, RFC1918, CGNAT, IPv6 loopback/ULA/mapped,
 * obfuscated numeric/octal/hex IPs, non-HTTP(S) schemes, embedded credentials, and unsafe redirects.
 */
import dns from "node:dns/promises";
import net from "node:net";

const USER_AGENT = "AgentSearchMCP/1.0 (+https://github.com/danlopes18-ctrl/agent-search-mcp)";
const ALLOWED_METHODS = new Set(["GET", "HEAD", "OPTIONS", "POST", "QUERY"]);
const BLOCKED_HOSTS = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
  "0.0.0.0"
]);

export function isPrivateIp(ip) {
  const raw = String(ip || "").replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (!raw) return true;
  const clean = raw.startsWith("::ffff:") ? raw.slice(7) : raw;

  if (net.isIPv4(clean)) {
    const [a, b, c] = clean.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }

  if (net.isIPv6(clean)) {
    const noZone = clean.split("%")[0];
    if (
      noZone === "::1" ||
      noZone === "::" ||
      /^(?:0+:){6,7}0*1?$/.test(noZone) ||
      noZone.startsWith("fc") ||
      noZone.startsWith("fd") ||
      noZone.startsWith("fe8") ||
      noZone.startsWith("fe9") ||
      noZone.startsWith("fea") ||
      noZone.startsWith("feb") ||
      noZone.startsWith("ff") ||
      noZone.startsWith("64:ff9b:")
    ) {
      return true;
    }
    return false;
  }
  return true;
}

export function normalizeAndValidateUrl(rawUrl) {
  let str = String(rawUrl || "").trim();
  if (!str) throw new Error("Missing required 'url' argument.");
  if (/\s/.test(str)) throw new Error("Invalid URL: whitespace is not allowed.");
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(str)) {
    str = `https://${str}`;
  }
  let parsed;
  try {
    parsed = new URL(str);
  } catch {
    throw new Error("Invalid URL format.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`SSRF blocked: unsupported protocol (${parsed.protocol})`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("SSRF blocked: embedded credentials are not allowed.");
  }
  return parsed;
}

export async function assertSafeHost(hostname) {
  const clean = String(hostname || "").replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (!clean) throw new Error("SSRF blocked: empty hostname.");
  if (BLOCKED_HOSTS.has(clean) || clean.endsWith(".local") || clean.endsWith(".internal") || clean.endsWith(".localhost")) {
    throw new Error(`SSRF blocked: private or internal host (${hostname})`);
  }
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(clean)) {
    throw new Error(`SSRF blocked: obfuscated numeric IP (${hostname})`);
  }
  if (net.isIP(clean)) {
    if (isPrivateIp(clean)) throw new Error(`SSRF blocked: private IP (${clean})`);
    return;
  }
  if (!clean.includes(".") || clean.startsWith(".") || clean.endsWith(".")) {
    throw new Error(`Invalid hostname: ${hostname}`);
  }
  const records = await dns.lookup(clean, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS resolution failed for ${hostname}`);
  }
  for (const rec of records) {
    if (isPrivateIp(rec.address)) {
      throw new Error(`SSRF blocked: ${hostname} resolved to private IP ${rec.address}`);
    }
  }
}

export async function safeFetch(rawUrl, opts = {}) {
  const {
    method = "GET",
    timeoutMs = 10000,
    maxRedirects = 4,
    maxBytes = 1_500_000,
    headers = {},
    body = undefined
  } = opts;

  const upper = String(method || "GET").toUpperCase();
  if (!ALLOWED_METHODS.has(upper)) throw new Error(`Unsupported HTTP method: ${upper}`);

  let current = normalizeAndValidateUrl(rawUrl);
  for (let hop = 0; hop <= maxRedirects; hop++) {
    await assertSafeHost(current.hostname);
    const init = {
      method: upper,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.8",
        ...headers
      }
    };
    if (body !== undefined && upper !== "GET" && upper !== "HEAD") init.body = body;

    const res = await fetch(current.toString(), init);
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc) return { status: res.status, finalUrl: current.toString(), headers: {}, text: "", byteLength: 0 };
      current = normalizeAndValidateUrl(new URL(loc, current).toString());
      continue;
    }

    const hdrs = {};
    res.headers.forEach((v, k) => { hdrs[k.toLowerCase()] = v; });

    if (upper === "HEAD") {
      return { status: res.status, finalUrl: current.toString(), headers: hdrs, text: "", byteLength: 0 };
    }

    const reader = res.body?.getReader?.();
    if (!reader) {
      const text = (await res.text()).slice(0, maxBytes);
      return { status: res.status, finalUrl: current.toString(), headers: hdrs, text, byteLength: Buffer.byteLength(text, "utf8") };
    }
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total <= maxBytes) {
        chunks.push(value);
      } else {
        chunks.push(value.subarray(0, Math.max(0, maxBytes - (total - value.byteLength))));
        await reader.cancel().catch(() => {});
        break;
      }
    }
    const buf = Buffer.concat(chunks.map(c => Buffer.from(c)));
    return { status: res.status, finalUrl: current.toString(), headers: hdrs, text: buf.toString("utf8"), byteLength: buf.byteLength };
  }
  throw new Error("Too many redirects.");
}
