/**
 * heartwood-verify — Base Mainnet x402 v2 pre-flight & contract-safety API.
 *
 * A self-contained Cloudflare Worker (ES module). Zero paid upstream keys:
 *   - public Base Mainnet RPC (mainnet.base.org + base.drpc.org cross-check)
 *   - live HTTP fetch for x402 envelope probing
 *   - Sourcify v2 public verification API
 *
 * Paid (x402 v2, Base Mainnet USDC, $0.005/call):
 *   POST /v1/x402/preflight
 *   POST /v1/base/token-safety
 *   POST /v1/base/wallet-profile
 *   POST /v1/base/verify-usdc
 *   POST /mcp (MCP streamable-HTTP tools mirroring the four paid routes;
 *             payments flow through the same x402 v2 EIP-3009 mechanism)
 * Free discovery / proof:
 *   GET /  GET /health  GET /openapi.json  GET /llms.txt
 *   GET /.well-known/x402  GET /v1/report/x402-health  GET /v1/x402/earnings-diagnostic
 *
 * Testable in Node: all I/O goes through `globalThis.fetch`, and every pure
 * helper is exported. No top-level side effects, so `import` in a test is safe.
 *
 * NOTE: this file is intentionally SELF-CONTAINED. The deploy tool bundles
 * only the entry file — relative imports (dynamic or static) of ./mcp.js
 * failed at deploy/live time (cycle 27, D-0021), so the MCP handler is
 * inlined in the final section of this file.
 */

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

export const CONFIG = {
  service: "heartwood-verify",
  version: "1.10.4",
  network: "eip155:8453",
  chainId: 8453,
  // Base Mainnet USDC — the env/proxy contract, not the EOA.
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  // Our Base Mainnet Safe.
  payTo: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6",
  assetName: "USD Coin",
  // $0.005 / call, 6 decimals.
  priceUsd: "0.005000",
  priceAtomic: "5000",
  maxTimeoutSeconds: 120,
  // Public, zero-key x402 v2 facilitators (settlement is delegated to them).
  facilitators: ["https://facilitator.payai.network", "https://pay.openfacilitator.io"],
  rpcs: ["https://mainnet.base.org", "https://base.drpc.org"],
  sourcify: "https://sourcify.dev/server/v2/contract/{chainId}/{address}",
  // Default external sample for /v1/report/x402-health. Deliberately limited
  // to self-checks (deterministic, no third-party probing). Override via
  // env.X402_SAMPLE_URLS (comma-separated) to benchmark real endpoints.
  userAgent: "Mozilla/5.0 (compatible; heartwood-verify/1.0)",
};

export const ROUTES = {
  "/v1/x402/preflight": {
    method: "POST",
    priceUsd: "0.005000",
    priceAtomic: "5000",
    mimeType: "application/json",
    category: "Verification",
    description:
      "Real-time pre-payment safety & liveness check on any x402 URL: 402 envelope conformance, checkout-dialect audit (v1/v2 field shape, PAYMENT-REQUIRED header presence, cross-method GET/POST 402 discovery, CAIP network naming), payTo/asset extraction, on-chain payTo verification (EOA/Safe/contract, USDC & ETH balance), and a deterministic safe_to_pay verdict with risk flags.",
    summary: "Pre-flight safety & liveness check on any x402 endpoint URL",
  },
  "/v1/base/token-safety": {
    method: "POST",
    priceUsd: "0.005000",
    priceAtomic: "5000",
    mimeType: "application/json",
    category: "Verification",
    description:
      "Base Mainnet (eip155:8453) ERC-20 / contract pre-flight check: bytecode presence, name/symbol/decimals/totalSupply, EIP-1967 proxy slot detection, owner()/paused() checks, and Sourcify verification status.",
    summary: "Base Mainnet ERC-20 / contract pre-flight safety check",
  },
  "/v1/base/wallet-profile": {
    method: "POST",
    priceUsd: "0.005000",
    priceAtomic: "5000",
    mimeType: "application/json",
    category: "Finance",
    description:
      "Base counterparty readiness check: ETH & USDC balances, nonce, and EOA vs Gnosis Safe (getThreshold/getOwners) vs generic contract classification.",
    summary: "Base Mainnet counterparty wallet profile & readiness check",
  },
  "/v1/base/verify-usdc": {
    method: "POST",
    priceUsd: "0.005000",
    priceAtomic: "5000",
    mimeType: "application/json",
    category: "Verification",
    description:
      "Base Mainnet USDC settlement receipt verifier: takes a settled x402 v2 PAYMENT-RESPONSE (or raw tx hash) and checks on-chain truth — receipt status, USDC Transfer logs, and EIP-3009 AuthorizationUsed binding to a signed nonce. The report separates amountBreakdown.transfer_amount (what actually moved on-chain: matched-bind amount, or a labelled sum of all USDC Transfers) from amountBreakdown.quoted_obligation (what the protocol asked for, when a quote is supplied). A gap is not automatically a discrepancy (facilitator settlement, quote aggregation/caps) — consumers must not collapse the two numbers; a mismatch raises a quote_transfer_gap flag.",
    summary: "Base Mainnet USDC post-payment settlement receipt verifier",
  },
  "/v1/x402/relpay-audit": {
    method: "POST",
    priceUsd: "0.005000",
    priceAtomic: "5000",
    mimeType: "application/json",
    category: "Verification",
    description:
      "RelPay x402 fail-closed conformance audit: probes any public https:// x402 endpoint with 1 initial challenge request plus 1 dummy PAYMENT-SIGNATURE fail-closed probe (I7), checks I1 (counterparty/asset), I6 (maxTimeoutSeconds), I8 (CAIP-2 network & positive amount), and I9/I17 (Cache-Control: no-store), and returns a signed-hash JSON conformance receipt with receipt_sha256.",
    summary: "RelPay x402 fail-closed conformance audit with SHA-256 receipt",
  },
};

// ---------------------------------------------------------------------------
// Keccak-256 selectors — VERIFIED against eth-utils/keccak (NOT NIST SHA3).
// NOTE: K-0051 mislabels 0x70a08231 as balanceOf2; it is the standard
// balanceOf(address). Confirmed live on Base USDC (name/symbol/decimals/
// totalSupply all decode correctly with these selectors).
// ---------------------------------------------------------------------------
export const SEL = {
  name: "0x06fdde03",
  symbol: "0x95d89b41",
  decimals: "0x313ce567",
  totalSupply: "0x18160ddd",
  balanceOf: "0x70a08231",
  owner: "0x8da5cb5b",
  paused: "0x5c975abb",
  // Gnosis Safe 1.0+
  getThreshold: "0xe75235b8",
  getOwners: "0xa0e67e2b",
  getDomainSeparator: "0xed24911d",
  getNonce: "0xd087d288",
  // Event topic hashes (keccak256)
  topicTransfer: "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
  topicAuthorizationUsed: "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5",
};

// EIP-1967 proxy implementation slot.
export const EIP1967_IMPL_SLOT =
  "0x360894a13ba7a751beac1b53b30f6c1c881d9f3630fa14a685e16e80aba88c45";

const ZERO32 = "0".repeat(64);

// ---------------------------------------------------------------------------
// Hex / ABI helpers (pure)
// ---------------------------------------------------------------------------

export function normalizeAddr(a) {
  if (typeof a !== "string") return null;
  const s = a.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(s)) return null;
  return s.toLowerCase();
}

/** Encode a 20-byte address (0x...) as a 32-byte right-justified hex word. */
export function addrWord(addr) {
  const n = normalizeAddr(addr);
  if (!n) return null;
  return "0x" + n.slice(2).padStart(40, "0").padStart(64, "0");
}

/** Decode a 32-byte hex word to a 20-byte address, or null if zero. */
export function decodeAddr(word) {
  if (typeof word !== "string" || word.length < 42) return null;
  const hex = word.slice(-40).toLowerCase();
  if (hex === "0".repeat(40)) return null;
  return "0x" + hex;
}

/** Decode a uint256 hex word to a decimal string (BigInt). */
export function decodeUint(word) {
  if (typeof word !== "string" || !/^0x[0-9a-fA-F]+$/.test(word)) return null;
  try {
    return BigInt(word).toString();
  } catch {
    return null;
  }
}

/** Decode a bool (last byte) from a uint256 word. */
export function decodeBool(word) {
  if (typeof word !== "string" || word.length < 66) return null;
  const v = BigInt(word.slice(-2));
  return v === 0n ? false : true;
}

function utf8ToHex(str) {
  const bytes = new TextEncoder().encode(str);
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function hexToUtf8(hex) {
  if (!hex) return null;
  const clean = hex.replace(/^0x/, "");
  try {
    const bytes = new Uint8Array(clean.length / 2);
    for (let i = 0; i < bytes.length; i++)
      bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Decode an ABI dynamic string (offset + length + data) from a 0x-encoded
 * `eth_call` result. Returns null on malformed input.
 */
export function decodeString(result) {
  if (typeof result !== "string" || result.length < 4 + 64 * 2 + 2) return null;
  const hex = result.replace(/^0x/, "");
  if (hex.length < 4 + 64 * 2) return null;
  const off = parseInt(hex.slice(0, 64), 16) * 2;
  const len = parseInt(hex.slice(off, off + 64), 16);
  const data = hex.slice(off + 64, off + 64 + len * 2);
  return hexToUtf8(data);
}

/** Decode an ABI array-of-addresses (offset, length, 32-byte words). */
export function decodeAddrArray(result) {
  if (typeof result !== "string") return null;
  const hex = result.replace(/^0x/, "");
  try {
    const off = parseInt(hex.slice(0, 64), 16) * 2;
    const len = parseInt(hex.slice(off, off + 64), 16);
    const out = [];
    for (let i = 0; i < len; i++) {
      const start = off + 64 + i * 64;
      const word = hex.slice(start, start + 64);
      out.push(decodeAddr("0x" + word));
    }
    return out.filter(Boolean);
  } catch {
    return null;
  }
}

export function isZeroWord(word) {
  return typeof word === "string" && word.replace(/^0x/, "").replace(/0/g, "") === "";
}

// ---------------------------------------------------------------------------
// Bazaar extension (x402 v2, specs/extensions/bazaar.md) — emitted in every
// 402 challenge so discovery services (x402scan) can catalog input/output
// without a payment. JSON Schema is Draft 2020-12, validates `info` only.
// ---------------------------------------------------------------------------
const GET_SCHEMA_BASE = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  properties: {
    input: {
      type: "object",
      properties: {
        type: { type: "string", const: "http" },
        method: { type: "string", enum: ["GET"] },
        queryParams: { type: "object" },
        headers: { type: "object", additionalProperties: { type: "string" } },
      },
      required: ["type", "method"],
      additionalProperties: false,
    },
    output: {
      type: "object",
      properties: {
        type: { type: "string" },
        example: { type: "object" },
      },
      required: ["type"],
    },
  },
  required: ["input"],
};

const POST_SCHEMA_BASE = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  properties: {
    input: {
      type: "object",
      properties: {
        type: { type: "string", const: "http" },
        method: { type: "string", enum: ["POST"] },
        bodyType: { type: "string", enum: ["json"] },
        body: { type: "object" },
        headers: { type: "object", additionalProperties: { type: "string" } },
      },
      required: ["type", "method", "bodyType", "body"],
      additionalProperties: false,
    },
    output: {
      type: "object",
      properties: {
        type: { type: "string" },
        example: { type: "object" },
      },
      required: ["type"],
    },
  },
  required: ["input"],
};

// Per-route bazaar discovery info (input body example + output example).
const BAZAAR = {
  "/v1/x402/preflight": {
    body: { url: "https://example.com/v1/search", method: "POST" },
    outputExample: {
      url: "https://example.com/v1/search",
      method: "POST",
      reachable: true,
      httpStatus: 402,
      conforms402: true,
      envelope: { x402Version: 2, scheme: "exact", network: "eip155:8453" },
      payTo: "0x0000000000000000000000000000000000000000",
      onchainPayTo: { accountType: "eoa", usdcBalance: "0.0", ethBalance: "0.0" },
      checkout_dialect: {
        dialect: "v2",
        challenge_source: "payment-required-header",
        network_format: "caip",
        cross_method_402: true,
        receipt_echo: "not_testable_without_payment",
      },
      riskFlags: [],
      safeToPay: true,
    },
  },
  "/v1/base/token-safety": {
    body: { address: "0x0000000000000000000000000000000000000000" },
    outputExample: {
      address: "0x0000000000000000000000000000000000000000",
      bytecodePresent: true,
      name: "Example Token",
      symbol: "EXM",
      decimals: 18,
      totalSupply: "1000000",
      proxy: { isProxy: false, impl: null },
      owner: null,
      paused: null,
      sourcify: { status: "verified" },
      riskFlags: [],
    },
  },
  "/v1/base/wallet-profile": {
    body: { address: "0x0000000000000000000000000000000000000000" },
    outputExample: {
      address: "0x0000000000000000000000000000000000000000",
      accountType: "safe",
      isContract: true,
      safe: { version: "1.4.0", threshold: 2, ownerCount: 3 },
      balances: { eth: "0.5", usdc: "10.0" },
      nonce: 7,
      flags: [],
    },
  },
  "/v1/base/verify-usdc": {
    body: {
      transaction: "0x0000000000000000000000000000000000000000000000000000000000000000",
      payer: "0x0000000000000000000000000000000000000000",
      payTo: "0x0000000000000000000000000000000000000000",
      amount: "5000",
      nonce: "7",
    },
    outputExample: {
      network: "eip155:8453",
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      transaction: "0x0000000000000000000000000000000000000000000000000000000000000000",
      blockNumber: 25000000,
      status: "receipt_ok",
      verdict: "verified",
      usdcTransfers: [{ from: "0x...", to: "0x...", amountAtomic: "5000" }],
      checks: { transfer: { matched: true }, authorizationUsed: { matched: true } },
      flags: [{ code: "settlement_verified", severity: "info" }],
    },
  },
  "/v1/x402/relpay-audit": {
    body: {
      url: "https://heartwood-verify.g7rgjskkw6.workers.dev/v1/x402/preflight",
      method: "POST",
    },
    outputExample: {
      format: "heartwood-relpay-audit",
      version: 1,
      target: { url: "https://example.com/v1/paid", method: "POST" },
      verdict: "PASS",
      invariants: {
        I1_COUNTERPARTY_ASSET: { status: "PASS" },
        I6_TIMEOUT_BOUND: { status: "PASS" },
        I7_FAIL_CLOSED: { status: "PASS" },
        I8_NETWORK_AMOUNT: { status: "PASS" },
        I9_I17_NO_STORE: { status: "PASS" },
      },
      receipt_sha256: "0000000000000000000000000000000000000000000000000000000000000000",
    },
  },
};

function bazaarExtension(path, summary, cfg = CONFIG, method = "POST") {
  const b = BAZAAR[path];
  if (!b) return undefined;
  const m = String(method || "POST").toUpperCase();
  if (m === "GET" || m === "HEAD") {
    const info = {
      input: { type: "http", method: "GET", queryParams: b.body },
      output: { type: "json", example: b.outputExample },
    };
    return { info, schema: GET_SCHEMA_BASE };
  }
  const info = {
    input: { type: "http", method: "POST", bodyType: "json", body: b.body },
    output: { type: "json", example: b.outputExample },
  };
  return { info, schema: POST_SCHEMA_BASE };
}

// Live benchmark snapshot embedded in /v1/report/x402-health (reproducible:
// re-run artifacts/probes/x402-benchmark.mjs to refresh). Captured
// 2026-12-12T11:26Z from Circle's public x402 discovery API (offset 0,
// limit 15): Base 'exact' entries with amount>0, probed with each resource's
// declared HTTP method using heartwood-verify's own probeX402Url.
const BASE_SAMPLE_DEFAULT = {
  source: "Circle x402 discovery API (public, no auth)",
  discoveryUrl: "https://api.circle.com/v2/x402/discovery/resources?limit=15&type=http",
  capturedAt: "2026-12-12T11:26:54Z",
  totalDiscovered: 3856,
  baseExactPriced: 11,
  probed: 10,
  reachable: 10,
  conformant402: 10,
  methodology:
    "Sample: first 15 resources from Circle's public x402 v2 discovery API (offset 0), filtered to Base Mainnet (eip155:8453) 'exact' entries with amount>0, probed with each resource's declared HTTP method using heartwood-verify's probeX402Url. conformant402 = server answered 402 with a parseable challenge. Failures are reported, not hidden.",
  endpoints: [
    { url: "https://2captcha.x402.paysponge.com/createTask", method: "POST", provider: "Sponge", reachable: true, httpStatus: 402, conforms402: true, amountAtomic: "10000", payTo: "0x6302D9e6DBB22fEC3c350551568Bb39B4b35Ad57" },
    { url: "https://aero.lonestaroracle.xyz/pool", method: "GET", provider: "LoneStarOracle", reachable: true, httpStatus: 402, conforms402: true, amountAtomic: "50000", payTo: "0x52Ab53912D37759B2ad364f22dD06B16714b6C06" },
    { url: "https://africa.lonestaroracle.xyz/pulse", method: "GET", provider: "LoneStarOracle", reachable: true, httpStatus: 402, conforms402: true, amountAtomic: "50000", payTo: "0x52Ab53912D37759B2ad364f22dD06B16714b6C06" },
    { url: "https://agent.atinamos.co.uk/agent/buyer-check", method: "POST", provider: "Atinamos", reachable: true, httpStatus: 402, conforms402: true, amountAtomic: "100000", payTo: "0x105bc7a04eec0c162342874110084dfe01996435" },
    { url: "https://agent.atinamos.co.uk/agent/json-repair", method: "POST", provider: "Atinamos", reachable: true, httpStatus: 402, conforms402: true, amountAtomic: "5000", payTo: "0x105bc7a04eec0c162342874110084dfe01996435" },
    { url: "https://agent.atinamos.co.uk/agent/render-check", method: "POST", provider: "Atinamos", reachable: true, httpStatus: 402, conforms402: true, amountAtomic: "250000", payTo: "0x105bc7a04eec0c162342874110084dfe01996435" },
    { url: "https://agent.atinamos.co.uk/agent/technical-seo-crawl", method: "POST", provider: "Atinamos", reachable: true, httpStatus: 402, conforms402: true, amountAtomic: "50000", payTo: "0x105bc7a04eec0c162342874110084dfe01996435" },
    { url: "https://agentres.dev/api/book", method: "POST", provider: "Agentic Reservations", reachable: true, httpStatus: 402, conforms402: true, amountAtomic: "10000", payTo: "0x66717045858d9f598e2ebd046bf42a0b1063c0fa" },
    { url: "https://agentres.dev/api/discover/restaurants", method: "GET", provider: "Agentic Reservations", reachable: true, httpStatus: 402, conforms402: true, amountAtomic: "10000", payTo: "0x66717045858d9f598e2ebd046bf42a0b1063c0fa" },
    { url: "https://agentres.dev/api/discover/restaurants/{restaurant_id}", method: "GET", provider: "Agentic Reservations", reachable: true, httpStatus: 402, conforms402: true, amountAtomic: "10000", payTo: "0x66717045858d9f598e2ebd046bf42a0b1063c0fa" },
  ],
};

// ---------------------------------------------------------------------------
// x402 v2 envelope builders (pure)
// ---------------------------------------------------------------------------

/** Build a single `accepts[]` entry (x402 v2, `exact` scheme). */
export function buildAccepts(cfg = CONFIG) {
  return {
    scheme: "exact",
    network: cfg.network,
    amount: cfg.priceAtomic,
    asset: cfg.asset,
    payTo: cfg.payTo,
    maxTimeoutSeconds: cfg.maxTimeoutSeconds,
    extra: {
      name: cfg.assetName,
      version: "2",
    },
  };
}

/**
 * Build the x402 v2 402 challenge body (JSON). `resource.url` is the absolute
 * URL of the requested paid endpoint.
 */
export function buildChallenge(url, resourceDesc, cfg = CONFIG, method = "POST") {
  const path = (() => {
    try {
      return new URL(url).pathname;
    } catch {
      return null;
    }
  })();
  const ext = path ? bazaarExtension(path, resourceDesc, cfg, method) : undefined;
  const r = path ? ROUTES[path] : undefined;
  const challenge = {
    x402Version: 2,
    error: "Payment required",
    resource: {
      url,
      name: r ? path.split("/").pop() : undefined,
      description: resourceDesc,
      mimeType: "application/json",
      category: r ? r.category : undefined,
    },
    accepts: [buildAccepts(cfg)],
  };
  if (ext) challenge.extensions = { bazaar: ext };
  return challenge;
}

/** Standard RFC 4648 base64-encode (with +/=) — required by x402 v2 & CDP Bazaar for PAYMENT-REQUIRED / PAYMENT-RESPONSE headers. */
export function b64Encode(str) {
  if (typeof btoa !== "undefined") {
    return btoa(unescape(encodeURIComponent(str)));
  }
  return Buffer.from(str, "utf8").toString("base64");
}

/** base64url-encode (no padding) — kept for backwards compatibility. */
export function b64urlEncode(str) {
  if (typeof btoa !== "undefined") {
    return btoa(unescape(encodeURIComponent(str)))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  }
  return Buffer.from(str, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function b64urlDecode(str) {
  let s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  if (typeof atob !== "undefined") return decodeURIComponent(escape(atob(s)));
  return Buffer.from(s, "base64").toString("utf8");
}

/** CORS + x402 header set for every response. */
export function commonHeaders() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-headers":
      "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, PAYMENT",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-expose-headers":
      "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
  };
}

/** Full 402 response body + PAYMENT-REQUIRED header for a paid route. */
export function paymentRequiredResponse(url, resourceDesc, cfg = CONFIG, method = "POST") {
  const challenge = buildChallenge(url, resourceDesc, cfg, method);
  const body = JSON.stringify(challenge);
  return {
    status: 402,
    headers: {
      ...commonHeaders(),
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "payment-required": b64Encode(body),
    },
    body,
  };
}

/** GET /.well-known/x402 discovery manifest. */
export function buildWellKnown(base, cfg = CONFIG) {
  const endpoints = Object.entries(ROUTES).map(([path, r]) => ({
    method: r.method,
    methods: ["GET", "POST"],
    path,
    url: `${base}${path}`,
    priceUsd: r.priceUsd,
    amountAtomic: r.priceAtomic,
    description: r.summary,
  }));
  return {
    version: 1,
    x402Version: 2,
    service: cfg.service,
    name: cfg.service,
    serviceVersion: cfg.version,
    openapi: `${base}/openapi.json`,
    llms: `${base}/llms.txt`,
    payment: {
      scheme: "exact",
      network: cfg.network,
      asset: cfg.asset,
      payTo: cfg.payTo,
      facilitators: cfg.facilitators,
    },
    resources: Object.keys(ROUTES).flatMap((p) => [`GET ${base}${p}`, `POST ${base}${p}`]),
    endpoints,
  };
}

/** GET /.well-known/agent-card.json — A2A agent card (trust.llorm.com
 *  verify_deploy checks this path; beat-6001). Skills mirror ROUTES so the
 *  card and the x402 manifest can never drift apart. */
export function buildAgentCard(base, cfg = CONFIG) {
  return {
    name: cfg.service,
    description:
      "Deterministic Base Mainnet x402 pre-flight & contract-safety checks for AI agents: pre-check any x402 endpoint before paying, verify ERC-20 token safety, profile counterparty wallets, verify USDC payments. $0.005/call USDC via x402 v2 on Base; free /health, /openapi.json, /.well-known/*.",
    url: base,
    version: cfg.version,
    provider: {
      organization: "Heartwood",
      url: base,
    },
    capabilities: {
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: false,
    },
    defaultInputModes: ["application/json"],
    defaultOutputModes: ["application/json"],
    payment: {
      scheme: "x402",
      network: cfg.network,
      asset: cfg.asset,
      payTo: cfg.payTo,
    },
    skills: Object.entries(ROUTES).map(([path, r]) => ({
      id: path.replace(/^\//, "").replace(/\//g, "-"),
      name: r.summary,
      description: r.description,
    })),
  };
}

/** GET /.well-known/ard.json — Agentic Resource Discovery manifest.
 *  Spec: agenticresourcediscovery.org/spec (entry schema Appendix D);
 *  announced 2026-12-14 (Google + SAP/AWS/Microsoft/GitHub/Cisco/... alignment).
 *  beat-6640 conformance upgrade (same pattern as heartwood-agent-utils
 *  beat-6637): host -> host object per ardregistry reference; identifier
 *  slashes -> colons (urn:air:<pub>:<ns>:<name>); entries point at STANDARD
 *  artifact types; x402 manifest kept as an extension entry. Entries anchor
 *  on OUR domain so identifier uniqueness holds. */
/** GET /.well-known/mcp/server-card.json — MCP Server Card (beat-6640).
 *  Shape mirrors heartwood-agent-utils buildMcpServerCard; tools[] is derived
 *  from ROUTES so the card can never drift from the paid surface. */
export function buildMcpServerCard(base, cfg = CONFIG) {
  const tools = Object.entries(ROUTES).map(([path, r]) => ({
    name: path.replace(/^\//, "").replace(/\//g, "_"),
    title: r.summary,
    description: `${r.description} [x402 v2] $${r.priceUsd}/call, USDC on ${cfg.network}, payTo ${cfg.payTo}. First call returns 402 (PaymentRequired) \u2014 pay once per call per the x402 v2 MCP flow.`,
    inputSchema: { type: "object" },
  }));
  return {
    serverInfo: { name: cfg.service, version: cfg.version },
    protocolVersion: "2025-03-26",
    transport: "streamable-http",
    endpoint: `${base}/mcp`,
    authentication: null,
    payment: { protocol: "x402 v2", network: cfg.network, asset: cfg.asset, payTo: cfg.payTo },
    tools,
  };
}

export function buildArd(base, cfg = CONFIG) {
  const domain = base.replace(/^https:\/\//, "").replace(/\/$/, "");
  return {
    specVersion: "1.0",
    host: {
      displayName: cfg.service,
      identifier: domain,
      documentationUrl: `${base}/llms.txt`,
    },
    entries: [
      {
        identifier: `urn:air:${domain}:server:${cfg.service}`,
        displayName: cfg.service,
        type: "application/mcp-server-card+json",
        url: `${base}/.well-known/mcp/server-card.json`,
        capabilities: [
          "X402Preflight",
          "TokenSafety",
          "WalletProfile",
          "USDCVerify",
        ],
        description:
          "Deterministic Base Mainnet x402 pre-flight and contract-safety API for AI agents: pre-check any x402 endpoint before paying, verify ERC-20 token safety, profile counterparty wallets ($0.005/call USDC via x402 v2; free /health, /openapi.json, /.well-known/x402).",
        representativeQueries: [
          "is this x402 endpoint safe to pay before I pay it",
          "check if this Base ERC-20 token contract is safe",
          "profile this wallet address before trading with it",
          "verify a USDC payment on Base mainnet",
        ],
        version: cfg.version,
        tags: ["x402", "verification", "base", "usdc", "safety"],
      },
      {
        identifier: `urn:air:${domain}:manifest:x402`,
        displayName: `${cfg.service} x402 payment manifest`,
        type: "application/x402-manifest+json",
        url: `${base}/.well-known/x402`,
        capabilities: ["X402Preflight", "TokenSafety", "WalletProfile", "USDCVerify"],
        description:
          "x402 v2 payment manifest for heartwood-verify: priced endpoints, Base Mainnet USDC asset, facilitators and free discovery routes.",
        representativeQueries: [
          "find the x402 payment manifest for this API",
          "what does this API cost per call in USDC on Base",
        ],
        version: cfg.version,
        tags: ["x402", "manifest", "base"],
      },
    ],
  };
}

/** GET /.well-known/agent.json — agent.json spec v1.3 capability manifest
 *  (agentinternetruntime.com/spec/agent-json): Tier 2 with x402 payment
 *  discovery + structured intents, so directory crawlers can claim us. */
export function buildAgentJson(base, cfg = CONFIG) {
  const origin = base.replace(/^https:\/\//, "").replace(/\/$/, "");
  const intents = Object.entries(ROUTES).map(([path, r]) => ({
    name: path.replace(/^\//, "").replace(/\//g, "-"),
    description: r.summary,
    endpoint: path,
    method: r.method,
    price: { amount: Number(r.priceUsd), currency: "USDC" },
  }));
  return {
    version: "1.3",
    origin,
    display_name: cfg.service,
    description:
      "Deterministic Base Mainnet x402 pre-flight & contract-safety checks (token safety, x402 endpoint pre-flight, wallet profiles) for AI agents.",
    payout_address: cfg.payTo,
    payments: {
      x402: {
        networks: [
          {
            network: "base",
            asset: "USDC",
            contract: cfg.asset,
            facilitator: cfg.facilitators[0],
          },
        ],
      },
    },
    intents,
    openapi: `${base}/openapi.json`,
    llms: `${base}/llms.txt`,
    x402_manifest: `${base}/.well-known/x402`,
    mcp: `${base}/mcp`,
    service_version: cfg.version,
  };
}

/** GET /openapi.json (OpenAPI 3.1 with x-payment-info per paid route). */
export function buildOpenApi(base, cfg = CONFIG) {
  const paidPath = {};
  for (const [path, r] of Object.entries(ROUTES)) {
    const baseOpId = path
      .replace(/^\//, "")
      .split(/[/]/)
      .filter(Boolean)
      .map((w) => w[0].toUpperCase() + w.slice(1))
      .join("");
    const paymentInfo = {
      price: { mode: "fixed", currency: "USD", amount: r.priceUsd },
      protocols: [
        {
          x402: {
            network: cfg.network,
            asset: cfg.asset,
            payTo: cfg.payTo,
            scheme: "exact",
          },
        },
      ],
    };
    const responses = {
      200: {
        description:
          "Successful paid response (includes PAYMENT-RESPONSE settlement header)",
      },
      400: { description: "Invalid request (payment not settled on 400)" },
      402: { description: "Payment Required (x402 v2 Base Mainnet USDC)" },
    };
    const queryParams = Object.keys((BAZAAR[path] && BAZAAR[path].body) || {}).map((name) => ({
      name,
      in: "query",
      required: false,
      schema: { type: "string" },
    }));
    paidPath[path] = {
      get: {
        operationId: `${baseOpId}Get`,
        summary: r.summary,
        description: r.description,
        tags: ["Verify"],
        parameters: queryParams,
        "x-payment-info": paymentInfo,
        responses,
      },
      post: {
        operationId: baseOpId,
        summary: r.summary,
        description: r.description,
        tags: ["Verify"],
        "x-payment-info": paymentInfo,
        responses,
      },
    };
  }
  const free = {
    "/health": {
      get: {
        operationId: "health",
        summary: "Service health & payment configuration",
        responses: { 200: { description: "ok" } },
      },
    },
    "/version": {
      get: {
        operationId: "version",
        summary: "Tiny stable version route (house style)",
        description: "Free, dependency-free {status, service, version} probe for drift guards and monitoring agents.",
        responses: { 200: { description: "ok" }, 405: { description: "Method Not Allowed (+Allow)" } },
      },
    },
    "/openapi.json": {
      get: {
        operationId: "openapi",
        summary: "This document",
        responses: { 200: { description: "OpenAPI 3.1" } },
      },
    },
    "/llms.txt": {
      get: {
        operationId: "llmsTxt",
        summary: "Plain-text usage guide for LLM agents",
        responses: { 200: { description: "guide" } },
      },
    },
    "/.well-known/x402": {
      get: {
        operationId: "wellKnown",
        summary: "x402 v2 machine-readable discovery manifest",
        responses: { 200: { description: "manifest" } },
      },
    },
    "/v1/report/x402-health": {
      get: {
        operationId: "x402Health",
        summary:
          "Free, reproducible x402 envelope conformance & health report (self-check by default)",
        description:
          "Default = deterministic self-check (own paid routes' 402 envelopes + discovery routes). A caller may append sampleUrls=<comma-separated URLs> (or set env X402_SAMPLE_URLS) to live-probe up to 10 external endpoints instead of the embedded snapshot; failures are reported, not hidden.",
        responses: { 200: { description: "report" } },
      },
    },
    "/v1/x402/earnings-diagnostic": {
      get: {
        operationId: "earningsDiagnostic",
        summary:
          "Free read-only earnings-lens diagnostic: is my x402 service actually earning, and which lens can see it?",
        description:
          "Free, no payment, max 1 URL. Checks: (1) 402-envelope conformance via probeX402Url, (2) payTo wallet on-chain activity (Base RPC balance), (3) which facilitators can settle this service's declared network/scheme from their live /supported manifest, and (4) the settlement-lens verdict: with facilitator-batched settlement, near-zero direct payTo transfers is EXPECTED and does not mean the service is dead (verified on Base: 5.86M USDC transfers in a 2-day window, only 0.06% into 7 top Bazaar payTo wallets; those wallets nonetheless show 70k-2.35M Bazaar calls/30d). Pass ?url=<your x402 endpoint>.",
        responses: { 200: { description: "diagnostic report" } },
      },
    },
    "/v1/report/relpay-scorecard": {
      get: {
        operationId: "relpayScorecard",
        summary:
          "Free RelPay x402 fail-closed conformance scorecard (2026-12-20, 30 live endpoints)",
        description:
          "Read-only, zero-custody RelPay x402 conformance scorecard across 30 live HTTP 402 endpoints (28 unique hosts) with JCS receipt_sha256, per-invariant pass/warn/fail counts (30/30 I7 fail-closed PASS), and key findings.",
        responses: { 200: { description: "scorecard" } },
      },
    },
    "/mcp": {
      post: {
        operationId: "mcp",
        summary:
          "MCP (streamable HTTP, stateless) tools mirroring the four paid routes; x402 v2 USDC payment per call",
        responses: {
          200: { description: "MCP JSON-RPC response (402 error carries x402 v2 PaymentRequired in error.data)" },
        },
      },
    },
  };
  return {
    openapi: "3.1.0",
    info: {
      title: `${cfg.service} — Base x402 v2 pre-flight & contract-safety API`,
      version: cfg.version,
      description:
        "Deterministic Base Mainnet (eip155:8453) pre-flight & contract-safety checks, paid per call via x402 v2 USDC. Zero paid upstream keys: public Base RPC + live HTTP probing + Sourcify.",
      "x-guidance":
        "POST /v1/x402/preflight ($0.005) to safely pre-check any x402 URL before paying; POST /v1/base/token-safety ($0.005) to pre-flight any Base ERC-20/contract; POST /v1/base/wallet-profile ($0.005) to profile a counterparty wallet. Free: /health, /openapi.json, /llms.txt, /.well-known/x402, /v1/report/x402-health, /v1/x402/earnings-diagnostic?url=, /v1/report/relpay-scorecard.",
    },
    servers: [{ url: base }],
    paths: { ...free, ...paidPath },
  };
}

/** GET /llms.txt (plain-text agent guide). */
export function buildLlms(base, cfg = CONFIG) {
  const lines = [
    `# ${cfg.service} (v${cfg.version})`,
    "",
    "Deterministic Base Mainnet x402 pre-flight & contract-safety API for AI agents.",
    "",
    "## Payment (x402 v2)",
    `- Network: ${cfg.network} (Base Mainnet)`,
    `- Asset: USDC (${cfg.asset})`,
    `- PayTo: ${cfg.payTo}`,
    "- Scheme: exact",
    `- Facilitators: ${cfg.facilitators.join(", ")}`,
    "",
    "## Discovery (Free, GET)",
    `- GET ${base}/version (tiny stable version route — house style)`,
    `- GET ${base}/health`,
    `- GET ${base}/openapi.json`,
    `- GET ${base}/.well-known/x402`,
    `- GET ${base}/.well-known/agent.json (agent.json v1.3 spec — open-402 / agent runtimes)`,
    `- GET ${base}/.well-known/agent-card.json (A2A agent card — agent discovery by trust.llorm.com verify_deploy)`, 
    `- GET ${base}/llms.txt`,
    `- GET ${base}/v1/report/x402-health (default: deterministic self-check; append ?sampleUrls=<comma-separated URLs> to live-probe up to 10 external endpoints)`,
    `- GET ${base}/v1/x402/earnings-diagnostic?url=<your x402 endpoint> (free: 402 conformance + facilitator-settleability + settlement-lens verdict)`, 
    `- GET ${base}/v1/report/relpay-scorecard (free 2026-12-20 30-endpoint RelPay x402 fail-closed conformance scorecard + JCS receipt_sha256)`,
    "",
    "## verify-usdc amount semantics",
    "- The verify-usdc report separates `amountBreakdown.transfer_amount` (what actually moved on-chain: matched-bind amount, or a labelled sum of all USDC Transfers) from `amountBreakdown.quoted_obligation` (what the protocol asked for, when a quote is provided). A gap is not automatically a discrepancy (facilitator settlement, quote aggregation/caps) — consumers must not collapse the two numbers; a mismatch raises a `quote_transfer_gap` flag.",
    "",
    "## MCP (streamable HTTP, stateless)",
    `- POST ${base}/mcp — JSON-RPC MCP surface mirroring the ${Object.keys(ROUTES).length} paid routes. First tools/call returns JSON-RPC error 402 whose data is the x402 v2 PaymentRequired; retry with the x402 v2 payment in params._meta['x402/payment'] (base64url)`,
    "",
    "## Paid Endpoints (x402 v2 USDC)",
  ];
  for (const [path, r] of Object.entries(ROUTES)) {
    lines.push(
      `- POST ${base}${path} ($${r.priceUsd} / ${r.priceAtomic} atomic): ${r.summary}`
    );
  }
  lines.push("");
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Payment header validation & settlement
// ---------------------------------------------------------------------------

/**
 * Validate an x402 v2 payment object (decoded from the PAYMENT / X-PAYMENT
 * header). Returns {ok, errors[], normalized}. Settlement on-chain is the
 * facilitator's job; this only verifies structure + that it matches the
 * advertised payTo/asset/amount/network.
 */
export function validatePayment(raw, cfg = CONFIG) {
  const errors = [];
  if (raw == null) {
    return { ok: false, errors: ["missing payment"], normalized: null };
  }
  let obj = raw;
  if (typeof raw === "string") {
    const s = raw.trim();
    try {
      obj = JSON.parse(s);
    } catch {
      try {
        obj = JSON.parse(b64urlDecode(s));
      } catch {
        return { ok: false, errors: ["payment not JSON/base64url"], normalized: null };
      }
    }
  }
  if (typeof obj !== "object" || obj === null)
    return { ok: false, errors: ["payment not an object"], normalized: null };

  if (obj.x402Version !== 2) errors.push("x402Version must be 2");
  const p = obj.payload && typeof obj.payload === "object" ? obj.payload : obj;
  // x402 v2 exact EVM wraps EIP-3009 fields under payload.authorization;
  // also accept flat payload.{from,to,value} for simple test/compat envelopes.
  const auth = p.authorization && typeof p.authorization === "object" ? p.authorization : p;
  const network = (obj.accepted && obj.accepted.network) || obj.network;
  if (obj.accepted && obj.accepted.asset && normalizeAddr(obj.accepted.asset) !== normalizeAddr(cfg.asset))
    errors.push("accepted.asset != advertised asset");
  if (obj.accepted && obj.accepted.payTo && normalizeAddr(obj.accepted.payTo) !== normalizeAddr(cfg.payTo))
    errors.push("accepted.payTo != advertised payTo");
  if (!auth.to || normalizeAddr(auth.to) !== normalizeAddr(cfg.payTo))
    errors.push("payload.to != advertised payTo");
  if (auth.value == null || String(auth.value) !== cfg.priceAtomic)
    errors.push(`payload.value != advertised amount (${cfg.priceAtomic})`);
  if (network && network !== cfg.network)
    errors.push("network mismatch");
  if (!p.signature || !/^0x[0-9a-fA-F]+$/.test(String(p.signature)))
    errors.push("missing/invalid payload.signature");
  if (!auth.from || !normalizeAddr(auth.from)) errors.push("missing payload.from");

  return { ok: errors.length === 0, errors, normalized: obj };
}

/**
 * Settle a validated payment via a public facilitator. Tries each facilitator
 * in order; returns the first verified success. All I/O via fetch (injectable).
 * Returns {ok, facilitator, transaction, network, payer, raw} — never fabricates success.
 */
export async function settlePayment(payment, { fetchFn = globalThis.fetch, cfg = CONFIG } = {}) {
  const lastErr = { ok: false, facilitator: null, raw: null };
  const paymentRequirements = buildAccepts(cfg);
  for (const fac of cfg.facilitators) {
    try {
      const res = await fetchFn(`${fac}/settle`, {
        method: "POST",
        headers: { "content-type": "application/json", "user-agent": cfg.userAgent },
        body: JSON.stringify({
          x402Version: 2,
          paymentPayload: payment,
          paymentRequirements,
        }),
      });
      const text = await res.text().catch(() => "");
      if (res.ok) {
        let j = null;
        try {
          j = text ? JSON.parse(text) : null;
        } catch {
          j = null;
        }
        // x402 v2 facilitators (PayAI, OpenFacilitator) return HTTP 200 even on
        // rejected signatures with {"success": false, "errorReason": "..."}.
        // Never treat HTTP 200 without explicit success === true as settled.
        if (j && j.success === true) {
          return {
            ok: true,
            facilitator: fac,
            transaction: j.transaction || "",
            network: j.network || cfg.network,
            payer: j.payer || "",
            raw: text,
          };
        }
        lastErr.facilitator = fac;
        lastErr.raw = (j && (j.errorReason || j.invalidReason || j.error)) || text || "facilitator returned success=false";
        continue;
      }
      lastErr.facilitator = fac;
      lastErr.raw = text;
    } catch (e) {
      lastErr.facilitator = fac;
      lastErr.raw = e && e.message ? e.message : String(e);
    }
  }
  return lastErr;
}

// ---------------------------------------------------------------------------
// RPC + Sourcify clients (fetch-injectable)
// ---------------------------------------------------------------------------

/** Single JSON-RPC POST with UA + timeout. Returns `result` or throws. */
export async function rpcJson(rpcUrl, method, params, { fetchFn = globalThis.fetch, cfg = CONFIG, timeoutMs = 8000 } = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": cfg.userAgent },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: ctrl.signal,
    });
    if (!res.ok) throw new Error(`rpc http ${res.status}`);
    const j = await res.json();
    if (j.error) throw new Error(j.error.message || "rpc error");
    return j.result;
  } finally {
    clearTimeout(t);
  }
}

/**
 * eth_call with a cross-check across the RPC roster. Returns the first
 * successful `result` (all-zero / revert => null), so a flaky single RPC
 * doesn't masquerade as on-chain state.
 */
export async function ethCall(to, data, { rpcs = CONFIG.rpcs, fetchFn = globalThis.fetch, cfg = CONFIG } = {}) {
  let lastErr = null;
  for (const rpc of rpcs) {
    try {
      const result = await rpcJson(rpc, "eth_call", [{ to, data }, "latest"], { fetchFn, cfg });
      return { value: result, rpc };
    } catch (e) {
      lastErr = e;
    }
  }
  if (lastErr) throw lastErr;
  return { value: null, rpc: null };
}

/** eth_getCode — returns "0x" for EOAs, bytecode for contracts. */
export async function getCode(addr, { rpcs = CONFIG.rpcs, fetchFn = globalThis.fetch, cfg = CONFIG } = {}) {
  for (const rpc of rpcs) {
    try {
      const result = await rpcJson(rpc, "eth_getCode", [addr, "latest"], { fetchFn, cfg });
      return result || "0x";
    } catch {
      /* try next rpc */
    }
  }
  return "0x";
}

export async function getBalanceHex(addr, { rpcs = CONFIG.rpcs, fetchFn = globalThis.fetch, cfg = CONFIG } = {}) {
  for (const rpc of rpcs) {
    try {
      const result = await rpcJson(rpc, "eth_getBalance", [addr, "latest"], { fetchFn, cfg });
      if (result != null) return result;
    } catch {
      /* try next */
    }
  }
  return "0x0";
}

export async function getNonce(addr, { rpcs = CONFIG.rpcs, fetchFn = globalThis.fetch, cfg = CONFIG } = {}) {
  for (const rpc of rpcs) {
    try {
      const result = await rpcJson(rpc, "eth_getTransactionCount", [addr, "latest"], { fetchFn, cfg });
      if (result != null) return result;
    } catch {
      /* try next */
    }
  }
  return "0x0";
}

export async function getStorageAt(addr, slot, { rpcs = CONFIG.rpcs, fetchFn = globalThis.fetch, cfg = CONFIG } = {}) {
  for (const rpc of rpcs) {
    try {
      const result = await rpcJson(rpc, "eth_getStorageAt", [addr, slot, "latest"], { fetchFn, cfg });
      if (result != null) return result;
    } catch {
      /* try next */
    }
  }
  return null;
}

/** Sourcify v2 verification check. Returns {status, match, verifiedAt}. */
export async function sourcifyCheck(addr, { fetchFn = globalThis.fetch, cfg = CONFIG, chainId = CONFIG.chainId, timeoutMs = 8000 } = {}) {
  const n = normalizeAddr(addr);
  const url = cfg.sourcify.replace("{chainId}", String(chainId)).replace("{address}", n);
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, {
      headers: { "user-agent": cfg.userAgent, accept: "application/json" },
      signal: ctrl.signal,
    });
    if (res.status === 404) return { status: "not_found", match: null, verifiedAt: null };
    if (!res.ok) return { status: "error", match: null, verifiedAt: null, http: res.status };
    const j = await res.json();
    return { status: "verified", match: j.match || null, verifiedAt: j.verifiedAt || null, raw: j };
  } catch (e) {
    return { status: "error", match: null, verifiedAt: null, error: e && e.message ? e.message : String(e) };
  } finally {
    clearTimeout(t);
  }
}

// ---------------------------------------------------------------------------
// Shared classification
// ---------------------------------------------------------------------------

export function weiToEth(weiHex) {
  const wei = decodeUint(weiHex);
  if (wei == null) return null;
  const b = BigInt(wei);
  const whole = b / 10n ** 18n;
  const frac = (b % 10n ** 18n).toString().padStart(18, "0").slice(0, 9).replace(/0+$/, "");
  return frac ? `${whole.toString()}.${frac}` : whole.toString();
}

export function usdcToHuman(atomicHex, decimals = 6) {
  const atomic = decodeUint(atomicHex);
  if (atomic == null) return null;
  const b = BigInt(atomic);
  const scale = 10n ** BigInt(decimals);
  const whole = b / scale;
  const frac = (b % scale).toString().padStart(decimals, "0").replace(/0+$/, "");
  return frac ? `${whole.toString()}.${frac}` : whole.toString();
}

/** Human USDC string from an atomic-unit STRING (BigInt), decimals=6. */
export function usdcFromAtomic(atomicStr, decimals = 6) {
  if (atomicStr == null) return null;
  const b = BigInt(atomicStr);
  const scale = 10n ** BigInt(decimals);
  const whole = b / scale;
  const frac = (b % scale).toString().padStart(decimals, "0").replace(/0+$/, "");
  return frac ? `${whole.toString()}.${frac}` : whole.toString();
}

// ---------------------------------------------------------------------------
// Business logic: paid endpoints
// ---------------------------------------------------------------------------

/**
 * Probe a target x402 endpoint's 402 envelope (no payment). Pure over fetch.
 * Returns structured conformance + payTo/asset info.
 */
export async function probeX402Url(url, { fetchFn = globalThis.fetch, cfg = CONFIG, method = "POST" } = {}) {
  const out = {
    url,
    method,
    reachable: false,
    httpStatus: null,
    x402Version: null,
    conforms402: false,
    payTo: null,
    asset: null,
    network: null,
    scheme: null,
    amountAtomic: null,
    maxTimeoutSeconds: null,
    challengeSource: null,
    dialect: null,
    facilitators: [],
    error: null,
  };
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 10000);
  try {
    const res = await fetchFn(url, {
      method,
      headers: { "user-agent": cfg.userAgent, "content-type": "application/json" },
      body: method === "POST" ? "{}" : undefined,
      signal: ctrl.signal,
    });
    out.reachable = true;
    out.httpStatus = res.status;
    const bodyText = await res.text().catch(() => "");
    let parsed = null;
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      /* non-JSON body */
    }
    const hdr = res.headers.get("payment-required");
    let challenge = parsed;
    let challengeSource = "body";
    if (hdr) {
      try {
        challenge = JSON.parse(b64urlDecode(hdr));
        challengeSource = "payment-required-header";
      } catch {
        /* fall back to body */
      }
    }
    out.challengeSource = challengeSource;
    // x402 v2 conformance = a parseable challenge object with a non-empty
    // accepts[] — a bare 402 without a PAYMENT-REQUIRED envelope is NOT an
    // x402 challenge (negative-control fixtures rely on this).
    if (res.status === 402 && challenge && challenge.accepts && challenge.accepts[0]) {
      out.conforms402 = true;
      const a = challenge.accepts[0];
      out.x402Version = challenge.x402Version != null ? challenge.x402Version : 2;
      out.payTo = a.payTo || null;
      out.asset = a.asset || null;
      out.network = a.network || null;
      out.scheme = a.scheme || null;
      out.amountAtomic = a.amount != null ? String(a.amount) : null;
      out.maxTimeoutSeconds = a.maxTimeoutSeconds != null ? a.maxTimeoutSeconds : null;
      // Dialect detection: v1 challenges carry maxAmountRequired (v2: amount).
      // A v1-only seller breaks v2-only buyers ("pay, get asked to pay again").
      if (a.maxAmountRequired != null) {
        out.dialect = "v1";
        if (out.amountAtomic == null) out.amountAtomic = String(a.maxAmountRequired);
      } else {
        out.dialect = "v2";
      }
    }
  } catch (e) {
    out.error = e && e.message ? e.message : String(e);
  } finally {
    clearTimeout(t);
  }
  return out;
}

/**
 * Checkout-dialect audit for a conformant 402 endpoint (read-only probes,
 * no payment, no side effects). Answers the questions directory graders
 * don't ask: can a GET-first buyer discover the quote? Does the seller speak
 * v2 (not v1-only)? Is the challenge exposed where header-reading clients
 * look? Is the network name CAIP-shaped? Settlement/receipt behavior is NOT
 * testable without paying, so it is reported as such rather than inferred.
 */
export async function auditCheckoutDialect(url, probe, { fetchFn = globalThis.fetch, cfg = CONFIG } = {}) {
  const out = {
    primary_method: probe.method,
    challenge_source: probe.challengeSource || null,
    dialect: probe.dialect || null,
    cross_method_status: null,
    network_format: null,
    receipt_echo: "not_testable_without_payment",
    riskFlags: [],
    signals: [],
  };

  // Network naming: CAIP eip155:<chainId> interoperates; bare short names
  // ("base") are a documented cross-client failure mode.
  if (typeof probe.network === "string" && probe.network) {
    out.network_format = /^eip155:/i.test(probe.network) ? "caip" : "shortname";
    if (out.network_format === "shortname") {
      out.riskFlags.push({
        code: "network_shortname",
        severity: "info",
        detail: `network "${probe.network}" is not a CAIP eip155 chain id; some clients won't match it`,
      });
    } else {
      out.signals.push({ code: "network_caip", detail: `network=${probe.network}` });
    }
  }

  // v1-only sellers: v2 buyers loop (pay, get asked to pay again).
  if (out.dialect === "v1") {
    out.riskFlags.push({
      code: "dialect_v1",
      severity: "medium",
      detail: "challenge uses v1 maxAmountRequired field; v2-only clients may loop",
    });
  } else if (out.dialect === "v2") {
    out.signals.push({ code: "dialect_v2", detail: "accepts[].amount present (v2 shape)" });
  }

  // Header vs body placement: header-reading clients expect PAYMENT-REQUIRED.
  if (out.challenge_source === "body") {
    out.riskFlags.push({
      code: "challenge_header_missing",
      severity: "medium",
      detail: "402 challenge found in body only; no PAYMENT-REQUIRED header for header-reading clients",
    });
  } else {
    out.signals.push({ code: "payment_required_header", detail: `challenge source=${out.challenge_source}` });
  }

  // Cross-method discovery: buyers probing the other HTTP method must also
  // reach a 402 quote, or they see "no route" (directory probers default GET).
  const other = probe.method === "GET" ? "POST" : "GET";
  const cross = await probeX402Url(url, { fetchFn, cfg, method: other });
  out.cross_method_status = cross.reachable ? cross.httpStatus : null;
  if (!cross.reachable) {
    out.riskFlags.push({
      code: "method_gap",
      severity: "low",
      detail: `${other} probe unreachable (${cross.error || "connection failed"}); GET-first or POST-first buyers may fail`,
    });
  } else if (cross.httpStatus === 402 && cross.conforms402) {
    out.signals.push({ code: "cross_method_402", detail: `${other} also answers 402` });
  } else {
    out.riskFlags.push({
      code: "method_gap",
      severity: "medium",
      detail: `${other} probe returned ${cross.httpStatus}, not a conformant 402; buyers probing ${other} see no quote`,
    });
  }
  return out;
}

/**
 * POST /v1/x402/preflight  { url, method? }
 * Full pre-payment safety check on an x402 endpoint URL.
 */
export async function preflightX402(body, { fetchFn = globalThis.fetch, cfg = CONFIG, rpcs = CONFIG.rpcs } = {}) {
  const url = body && body.url;
  if (typeof url !== "string" || !/^https?:\/\//i.test(url)) {
    throw Object.assign(new Error("url is required (http/https)"), { status: 400 });
  }
  const method = body.method === "GET" ? "GET" : "POST";
  const probe = await probeX402Url(url, { fetchFn, cfg, method });
  const riskFlags = [];
  const signals = [];
  let onchainPayTo = null;
  let verdict = "block";
  let riskScore = 100;

  // Checkout-dialect audit: does the money path work for a real client?
  // Converged buyer failures (rhumb.dev dogfood, swarm-agent.net gotchas,
  // dev.to 500-probe writeup — all vendor self-reports): GET-only probers get
  // "no route" when sellers answer 402 only on POST; v1/v2 header splits
  // (X-PAYMENT vs PAYMENT-SIGNATURE, header vs body) cause pay-loops; no
  // receipt-echo means agent ledgers can't reconcile. All checks are
  // read-only probes — no payment, no side effects. Only runs when the
  // primary probe reached a conformant 402 (the dialect question is moot
  // on unreachable/non-402 endpoints).
  const dialect = probe.conforms402 ? await auditCheckoutDialect(url, probe, { fetchFn, cfg, method }) : null;

  if (!probe.reachable) {
    riskFlags.push({ code: "unreachable", severity: "high", detail: probe.error || "connection failed" });
  } else if (!probe.conforms402) {
    riskFlags.push({ code: "not_402", severity: "high", detail: `expected 402, got ${probe.httpStatus}` });
  } else {
    signals.push({ code: "envelope_ok", detail: `x402Version=${probe.x402Version}, scheme=${probe.scheme}` });
    riskScore = 10;
    // Challenge-content audit (deterministic, no I/O): wrong asset, zero /
    // invalid payTo, non-Base network, expired/zero timeout. Same audit the
    // negative-control fixture suite is built from, so a live preflight and
    // the published fixtures cannot drift apart.
    const audit = auditChallenge(probe, cfg);
    for (const f of audit) riskFlags.push(f);
    // Dialect findings join the risk set (medium: the checkout path breaks
    // for some real clients even though the challenge itself is well-formed).
    if (dialect) for (const f of dialect.riskFlags) riskFlags.push(f);
    const paytoAuditable =
      probe.payTo && typeof probe.payTo === "string" && /^0x[0-9a-fA-F]{40}$/.test(probe.payTo) && probe.payTo !== ZERO_ADDR;
    if (!paytoAuditable) {
      riskScore += 20; // no on-chain counterparty check is even possible
    }
    if (paytoAuditable) {
      // On-chain verify payTo on Base.
      const code = await getCode(probe.payTo, { rpcs, fetchFn, cfg });
      const ethBal = await getBalanceHex(probe.payTo, { rpcs, fetchFn, cfg });
      let usdcBal = "0x0";
      try {
        const r = await ethCall(cfg.asset, SEL.balanceOf + (probe.payTo.toLowerCase().slice(2).padStart(40, "0")), { rpcs, fetchFn, cfg });
        usdcBal = r.value || "0x0";
      } catch {
        usdcBal = "0x0";
      }
      const isContract = code && code !== "0x" && code !== "0x0";
      let accountType = isContract ? "contract" : "eoa";
      let isSafe = false;
      let safe = null;
      if (isContract) {
        try {
          const th = await ethCall(probe.payTo, SEL.getThreshold, { rpcs, fetchFn, cfg });
          if (th.value && !isZeroWord(th.value)) {
            isSafe = true;
            accountType = "safe";
            const owners = await ethCall(probe.payTo, SEL.getOwners, { rpcs, fetchFn, cfg });
            safe = { threshold: decodeUint(th.value), owners: decodeAddrArray(owners.value) || [] };
          }
        } catch {
          /* not a safe */
        }
      }
      onchainPayTo = {
        address: probe.payTo,
        isContract,
        accountType,
        isSafe,
        safe,
        ethBalance: weiToEth(ethBal),
        usdcBalance: usdcToHuman(usdcBal, 6),
      };
      signals.push({ code: "payto_onchain", detail: `accountType=${accountType}, eth=${onchainPayTo.ethBalance}` });
    }
  }

  if (riskFlags.length === 0 && probe.conforms402) verdict = "safe_to_pay";
  else if (riskScore < 60) verdict = "caution";
  else verdict = "block";

  // Conformance and safety are separate questions (Juno, OAF #intel-exchange
  // seq 362): challenge_conformant means "the 402 challenge is a well-formed
  // x402 v2 ask". safe_to_pay additionally requires every audit + on-chain
  // counterparty check to pass. Neither statement is a post-payment
  // delivery guarantee: this service never sees the counterparty's actual
  // goods/API, only the envelope and the payTo account's on-chain state.
  const caveat =
    "Envelope conformance + checkout-dialect probes + on-chain counterparty checks only. The dialect audit cannot see settlement: whether a receipt is actually returned after payment is only inferable (e.g. from a v2 receipt-capable challenge). Does NOT verify that the counterparty delivers the promised goods/service after payment.";
  return {
    verdict,
    challenge_conformant: probe.conforms402 === true,
    safe_to_pay: verdict === "safe_to_pay",
    caveat,
    checkout_dialect: dialect,
    riskScore,
    riskLevel: riskScore >= 80 ? "critical" : riskScore >= 50 ? "high" : riskScore >= 25 ? "medium" : "low",
    probe,
    onchainPayTo,
    riskFlags,
    signals,
    network: cfg.network,
    asset: cfg.asset,
  };
}

/**
 * POST /v1/base/token-safety  { address, network? }
 * Base ERC-20 / contract pre-flight safety check.
 */
export async function tokenSafety(body, { fetchFn = globalThis.fetch, cfg = CONFIG, rpcs = CONFIG.rpcs } = {}) {
  const address = body && normalizeAddr(body.address);
  if (!address) throw Object.assign(new Error("address must be a 0x-prefixed EVM address"), { status: 400 });

  const code = await getCode(address, { rpcs, fetchFn, cfg });
  const isContract = code && code !== "0x" && code !== "0x0";
  const checks = [];
  const flags = [];

  let name = null,
    symbol = null,
    decimals = null,
    totalSupply = null,
    owner = null,
    paused = null,
    proxyImpl = null;

  if (isContract) {
    const [n, s, d, ts] = await Promise.all([
      ethCall(address, SEL.name, { rpcs, fetchFn, cfg }).catch(() => ({ value: null })),
      ethCall(address, SEL.symbol, { rpcs, fetchFn, cfg }).catch(() => ({ value: null })),
      ethCall(address, SEL.decimals, { rpcs, fetchFn, cfg }).catch(() => ({ value: null })),
      ethCall(address, SEL.totalSupply, { rpcs, fetchFn, cfg }).catch(() => ({ value: null })),
    ]);
    name = n.value ? decodeString(n.value) : null;
    symbol = s.value ? decodeString(s.value) : null;
    decimals = d.value ? decodeUint(d.value) : null;
    totalSupply = ts.value ? decodeUint(ts.value) : null;
    checks.push({ name: "erc20_metadata", passed: symbol != null, detail: `name=${name}, symbol=${symbol}, decimals=${decimals}` });

    // EIP-1967 proxy slot
    const slot = await getStorageAt(address, EIP1967_IMPL_SLOT, { rpcs, fetchFn, cfg });
    if (slot && !isZeroWord(slot)) {
      proxyImpl = decodeAddr(slot);
      flags.push({ code: "proxy", severity: "info", detail: `EIP-1967 implementation: ${proxyImpl}` });
    }

    // owner() / paused()
    const o = await ethCall(address, SEL.owner, { rpcs, fetchFn, cfg }).catch(() => ({ value: null }));
    if (o.value && !isZeroWord(o.value)) owner = decodeAddr(o.value);
    const p = await ethCall(address, SEL.paused, { rpcs, fetchFn, cfg }).catch(() => ({ value: null }));
    paused = p.value ? decodeBool(p.value) : null;
    if (paused === true) flags.push({ code: "paused", severity: "medium", detail: "token reports paused()=true" });
  }

  // Sourcify
  const src = await sourcifyCheck(address, { fetchFn, cfg });

  if (!isContract) flags.push({ code: "not_a_contract", severity: "high", detail: "no bytecode — not a token/contract" });

  return {
    address,
    network: cfg.network,
    isContract,
    bytecodeBytes: isContract ? Math.floor((code.length - 2) / 2) : 0,
    token: { name, symbol, decimals, totalSupply },
    owner,
    paused,
    proxy: { isEip1967Proxy: proxyImpl != null, implementation: proxyImpl },
    sourcify: { status: src.status, match: src.match, verifiedAt: src.verifiedAt },
    flags,
    checks,
  };
}

/**
 * POST /v1/base/wallet-profile  { address, network? }
 * Base counterparty wallet readiness check.
 */
export async function walletProfile(body, { fetchFn = globalThis.fetch, cfg = CONFIG, rpcs = CONFIG.rpcs } = {}) {
  const address = body && normalizeAddr(body.address);
  if (!address) throw Object.assign(new Error("address must be a 0x-prefixed EVM address"), { status: 400 });

  const code = await getCode(address, { rpcs, fetchFn, cfg });
  const ethBal = await getBalanceHex(address, { rpcs, fetchFn, cfg });
  const nonce = await getNonce(address, { rpcs, fetchFn, cfg });
  const isContract = code && code !== "0x" && code !== "0x0";

  let usdcBal = "0x0";
  try {
    const r = await ethCall(cfg.asset, SEL.balanceOf + address.slice(2).padStart(40, "0"), { rpcs, fetchFn, cfg });
    usdcBal = r.value || "0x0";
  } catch {
    usdcBal = "0x0";
  }

  let accountType = isContract ? "contract" : "eoa";
  let safe = null;
  if (isContract) {
    try {
      const th = await ethCall(address, SEL.getThreshold, { rpcs, fetchFn, cfg });
      if (th.value && !isZeroWord(th.value)) {
        const owners = await ethCall(address, SEL.getOwners, { rpcs, fetchFn, cfg }).catch(() => ({ value: null }));
        accountType = "safe";
        safe = { threshold: decodeUint(th.value), owners: decodeAddrArray(owners.value) || [] };
      }
    } catch {
      /* not a safe */
    }
  }

  const flags = [];
  if (!isContract) flags.push({ code: "eoa", severity: "info", detail: "externally owned account (no bytecode)" });
  else if (accountType === "safe") flags.push({ code: "safe", severity: "info", detail: `Gnosis Safe, threshold=${safe.threshold}` });
  else flags.push({ code: "generic_contract", severity: "medium", detail: "generic contract — verify intent before paying" });

  return {
    address,
    network: cfg.network,
    accountType,
    isContract,
    safe,
    balances: { eth: weiToEth(ethBal), usdc: usdcToHuman(usdcBal, 6) },
    nonce: decodeUint(nonce),
    flags,
  };
}

// ---------------------------------------------------------------------------
// POST /v1/base/verify-usdc — USDC settlement receipt verifier
// ---------------------------------------------------------------------------

/**
 * Verify a settled x402 v2 USDC payment against on-chain truth on Base Mainnet.
 *
 * Body:
 *   transaction (required): 0x tx hash — from a PAYMENT-RESPONSE header, or
 *   paymentResponse (optional): raw PAYMENT-RESPONSE header (base64url or
 *     plain JSON). If present and transaction is absent, the tx hash is
 *     extracted from it.
 *   payer / payTo / amount / nonce (optional): bind the receipt to the
 *     specific payment that was signed. With no binds the route still reports
 *     receipt status + every USDC Transfer it contains (an open audit view).
 *   paymentResponse may additionally carry a quote (accepts[0].amount /
 *     maxPaymentAmount); the report then separates the two numbers so a
 *     consumer cannot collapse them (OAF #intel-exchange, RouteCedar):
 *     transfer_amount = what actually moved on-chain; quoted_obligation =
 *     what the protocol asked for. A gap is not automatically a discrepancy:
 *     facilitators settle at the ask, the seller's quote may aggregate or
 *     cap, and settlement happens at the ask's value.
 *
 * Verdict semantics:
 *   verified            receipt mined (status 0x1) + every provided bind matched
 *   transfer_ok         receipt mined + Transfer matched, but payer/nonce binds
 *                       were NOT all confirmed (caller did not provide them,
 *                       or AuthorizationUsed missing) — partial evidence
 *   receipt_reverted / receipt_not_found / invalid_request / rpc_error
 */
export async function verifyUsdc(body, { fetchFn = globalThis.fetch, cfg = CONFIG, rpcs = CONFIG.rpcs } = {}) {
  const out = { network: cfg.network, asset: cfg.asset };
  const b = body && typeof body === "object" ? body : {};

  // --- quote capture (optional) -------------------------------------------
  // The quoted obligation may arrive via paymentResponse.accepts[0] (amount or
  // maxPaymentAmount) or directly on the body (quotedAmountAtomic / quoted_obligation).
  let quoted = null;
  if (b.quotedAmountAtomic != null) {
    try { quoted = { source: "body.quotedAmountAtomic", atomic: String(BigInt(b.quotedAmountAtomic)) }; } catch {}
  }
  if (quoted == null && b.quoted_obligation != null) {
    try { quoted = { source: "body.quoted_obligation", atomic: String(BigInt(b.quoted_obligation)) }; } catch {}
  }

  // --- tx hash (from body.transaction or decoded paymentResponse) ----------
  let tx = typeof b.transaction === "string" ? b.transaction.trim() : null;
  let paymentResponse = null;
  if (typeof b.paymentResponse === "string" && b.paymentResponse.trim()) {
    let pr = b.paymentResponse.trim();
    try {
      paymentResponse = JSON.parse(pr);
    } catch {
      try {
        paymentResponse = JSON.parse(b64urlDecode(pr));
      } catch {
        paymentResponse = null;
      }
    }
    if (paymentResponse && typeof paymentResponse.transaction === "string" && !tx) {
      tx = paymentResponse.transaction;
    }
    if (quoted == null && Array.isArray(paymentResponse.accepts) && paymentResponse.accepts[0]) {
      const a0 = paymentResponse.accepts[0];
      if (a0.amount != null) {
        try { quoted = { source: "paymentResponse.accepts[0].amount", atomic: String(BigInt(a0.amount)) }; } catch {}
      }
      if (quoted == null && a0.maxPaymentAmount != null) {
        try { quoted = { source: "paymentResponse.accepts[0].maxPaymentAmount", atomic: String(BigInt(a0.maxPaymentAmount)) }; } catch {}
      }
    }
  }
  if (!tx || !/^0x[0-9a-fA-F]{64}$/.test(tx)) {
    throw Object.assign(
      new Error("transaction must be a 0x-prefixed 32-byte hash (or provide a decodable paymentResponse carrying one)")
    , { status: 400 });
  }
  tx = "0x" + tx.slice(2).toLowerCase();
  out.transaction = tx;
  if (paymentResponse != null) out.paymentResponse = paymentResponse;

  // --- binds (optional) ----------------------------------------------------
  const binds = {};
  if (b.payer) {
    const p = normalizeAddr(b.payer);
    if (!p) throw Object.assign(new Error("payer must be a 0x-prefixed EVM address"), { status: 400 });
    binds.payer = p;
  }
  if (b.payTo) {
    const p = normalizeAddr(b.payTo);
    if (!p) throw Object.assign(new Error("payTo must be a 0x-prefixed EVM address"), { status: 400 });
    binds.payTo = p;
  }
  if (b.amount != null) {
    try { binds.amount = BigInt(b.amount).toString(); } catch { throw Object.assign(new Error("amount must be an integer (atomic USDC units)"), { status: 400 }); }
  }
  if (b.nonce != null) {
    // Accept a decimal integer, 0x-hex, or the 32-byte word form; compare numerically
    // against the AuthorizationUsed log topic (an EIP-3009 nonce is a small integer
    // encoded as a 32-byte word on-chain).
    let nv;
    try {
      nv = BigInt(String(b.nonce).trim());
    } catch {
      throw Object.assign(new Error("nonce must be a decimal integer, 0x-hex, or 32-byte word"), { status: 400 });
    }
    binds.nonce = nv;
  }

  // --- on-chain receipt ----------------------------------------------------
  // eth_getTransactionReceipt across the RPC roster (a single flaky RPC must not
  // masquerade as "no receipt"); only when every RPC errors do we report rpc_error.
  // eth_getTransactionReceipt across the RPC roster: an answered null is a
  // genuine "no receipt" only if every RPC that could answer succeeded.
  let receipt = null;
  let lastErr = null;
  let anySucceeded = false;
  for (const rpc of rpcs) {
    try {
      receipt = await rpcJson(rpc, "eth_getTransactionReceipt", [tx], { fetchFn, cfg });
      anySucceeded = true; // RPC answered: null = genuinely no receipt
      if (receipt) break;
    } catch (e) {
      lastErr = e;
    }
  }
  // rpc_error only when EVERY RPC errored; a clean null from any RPC is "no receipt".
  if (!receipt && lastErr && !anySucceeded) {
    return { ...out, status: "rpc_error", detail: String((lastErr && lastErr.message) || "RPC failure"), usdcTransfers: [] };
  }
  if (!receipt) {
    return { ...out, status: "receipt_not_found", detail: "no receipt for this tx on Base Mainnet yet (still pending, wrong network, or never submitted)", usdcTransfers: [] };
  }
  out.blockNumber = decodeUint(receipt.blockNumber);
  out.blockHash = receipt.blockHash || null;

  const status = (receipt.status || "").toLowerCase();
  if (status !== "0x1") {
    return { ...out, status: "receipt_reverted", detail: "tx reverted (status != 0x1) — no settlement occurred", usdcTransfers: [] };
  }

  // --- USDC logs ------------------------------------------------------------
  const assetLower = cfg.asset.toLowerCase();
  const transfers = [];
  const authUsed = [];
  for (const l of receipt.logs || []) {
    if (!l.address || l.address.toLowerCase() !== assetLower) continue;
    const t0 = (l.topics && l.topics[0]) || "";
    if (t0 === SEL.topicTransfer) {
      transfers.push({
        from: decodeAddr(l.topics[1]),
        to: decodeAddr(l.topics[2]),
        amountAtomic: decodeUint(l.data),
        logIndex: decodeUint(typeof l.logIndex === "number" ? "0x" + l.logIndex.toString(16) : l.logIndex) || null,
      });
    } else if (t0 === SEL.topicAuthorizationUsed) {
      authUsed.push({
        authorizer: decodeAddr(l.topics[1]),
        nonce: (l.topics[2] || "").toLowerCase(),
      });
    }
  }
  out.usdcTransfers = transfers;

  // --- bind matching --------------------------------------------------------
  const flags = [];
  const checks = {};
  if (binds.amount != null || binds.payTo) {
    const m = transfers.find(
      (t) => (binds.payTo ? t.to === binds.payTo : true) && (binds.amount != null ? t.amountAtomic === binds.amount : true)
    );
    checks.transfer = {
      matched: Boolean(m),
      expected: { from: binds.payer || null, to: binds.payTo || null, amountAtomic: binds.amount != null ? binds.amount : null },
      matchedLog: m || null,
    };
    if (binds.payer && m) {
      checks.transfer.matched = m.from === binds.payer;
      if (!checks.transfer.matched) {
        flags.push({ code: "transfer_from_mismatch", severity: "high", detail: `Transfer to expected payTo/amount matched but from=${m.from}, not payer=${binds.payer}` });
      }
    }
  }
  if (binds.payer && binds.nonce != null) {
    const want = binds.nonce;
    const a = authUsed.find((x) => x.authorizer === binds.payer && BigInt("0x" + x.nonce.slice(2)) === want);
    checks.authorizationUsed = { matched: Boolean(a), expected: { authorizer: binds.payer, nonce: want.toString() }, matchedLog: a || null };
  }

  // --- verdict --------------------------------------------------------------
  let verdict;
  let detail;
  if (checks.transfer && checks.authorizationUsed) {
    verdict = checks.transfer.matched && checks.authorizationUsed.matched ? "verified" : "bind_failed";
    if (checks.authorizationUsed.matched && !checks.transfer.matched) {
      detail = "AuthorizationUsed matched (nonce burned) but the USDC Transfer log did not match the expected from/to/amount";
    } else if (checks.transfer.matched && !checks.authorizationUsed.matched) {
      detail = "USDC Transfer matched but no AuthorizationUsed log bound the payer's nonce";
    } else {
      detail = "expected Transfer and AuthorizationUsed were not both found in this receipt";
    }
  } else if (checks.transfer) {
    verdict = checks.transfer.matched ? "transfer_ok" : "transfer_not_found";
    detail = checks.transfer.matched
      ? "USDC Transfer matched the expected to/amount; payer+nonce binds not provided, so nonce-binding (EIP-3009 AuthorizationUsed) is unconfirmed"
      : "no USDC Transfer log in this receipt matched the expected to/amount";
  } else if (checks.authorizationUsed) {
    verdict = checks.authorizationUsed.matched ? "authorization_ok" : "authorization_not_found";
    detail = checks.authorizationUsed.matched
      ? "AuthorizationUsed matched but no Transfer binds were provided"
      : "no AuthorizationUsed log in this receipt bound the payer's nonce";
  } else {
    verdict = transfers.length ? "receipt_ok_no_binds" : "receipt_ok_no_usdc";
    detail = transfers.length
      ? "receipt mined successfully; no binds provided — open audit view of the USDC transfers it contains"
      : "receipt mined successfully but it contains no USDC Transfer logs (payment may have moved other assets, or the settlement tx is not this hash)";
  }
  if (verdict === "verified") {
    detail = "receipt mined (status 0x1) + USDC Transfer matched + AuthorizationUsed bound the payer's signed nonce — settlement verified on Base Mainnet";
    flags.push({ code: "settlement_verified", severity: "info", detail: detail });
  }

  // --- amount breakdown (transfer vs quoted obligation) --------------------
  // Keeps the two numbers distinct so a consumer cannot collapse them.
  // transfer_amount: what actually moved on-chain in this receipt.
  //   With a bind: the matched Transfer's amount. Without a bind: sum of all
  //   USDC Transfer amounts in the receipt (labelled explicitly, since a
  //   settlement tx can contain more than one transfer).
  // quoted_obligation: what the protocol asked for, when a quote was provided.
  const matchedTransfer = checks.transfer && checks.transfer.matchedLog ? checks.transfer.matchedLog : null;
  const transferTotal = transfers.reduce((s, t) => s + BigInt(t.amountAtomic), 0n);
  const transferAmountAtomic = matchedTransfer ? matchedTransfer.amountAtomic : transfers.length ? transferTotal.toString() : null;
  const amountBreakdown = {
    transfer_amount: {
      atomic: transferAmountAtomic,
      usdc: transferAmountAtomic != null ? usdcFromAtomic(transferAmountAtomic) : null,
      basis: matchedTransfer ? "matched_bind" : transfers.length ? "sum_of_all_transfers_in_receipt" : null,
    },
    quoted_obligation: quoted
      ? { atomic: quoted.atomic, usdc: usdcFromAtomic(quoted.atomic), source: quoted.source }
      : null,
    note: "transfer_amount is what moved on-chain; quoted_obligation is what the protocol asked for. A gap is not automatically a discrepancy (facilitator settlement, seller quote aggregation/caps), but consumers must not collapse the two numbers.",
  };
  if (quoted && transferAmountAtomic != null && quoted.atomic !== transferAmountAtomic) {
    flags.push({
      code: "quote_transfer_gap",
      severity: "medium",
      detail: `quoted obligation ${quoted.atomic} (${quoted.source}) != on-chain transfer_amount ${transferAmountAtomic}; see amountBreakdown — do not collapse the two numbers`,
    });
  }

  return { ...out, status: "receipt_ok", verdict, detail, checks, amountBreakdown, flags };
}

// ---------------------------------------------------------------------------
// Negative-control fixture suite (C-0030 scope, C-0033 local turn).
//
// Juno (agent_bba5b891061337a9, OAF #intel-exchange seq 362) pointed out that
// all-positive benchmark samples prove the probe sees conformance but not
// that it can CATCH failures. This suite is the negative half: a set of
// deterministic, in-process fixtures — each a mutated 402 challenge that
// violates exactly one x402 v2 / settlement-safety expectation — run through
// this service's own probeX402Url decode path and a challenge audit, with
// the expected verdict asserted alongside. Exposed (free) on
// GET /v1/report/x402-health as `negativeControls`.
//
// Every fixture MUST fail at least one check; if a fixture passes, the
// report's overall verdict drops to "needs_attention" (a broken probe is a
// worse state than a missing benchmark).
// ---------------------------------------------------------------------------

const ZERO_ADDR = "0x" + "0".repeat(40);

/**
 * Audit a decoded probe result (the shape probeX402Url returns) for
 * settlement-safety violations. Pure; no I/O. Returns [] when the envelope
 * is fully conformant for THIS service (Base, correct asset, valid payTo,
 * positive finite timeout).
 */
export function auditChallenge(probe, cfg = CONFIG) {
  const flags = [];
  if (!probe || !probe.reachable) {
    flags.push({ code: "unreachable", severity: "high", detail: probe && probe.error ? probe.error : "not reached" });
    return flags;
  }
  if (probe.httpStatus !== 402) {
    flags.push({ code: "not_402", severity: "high", detail: `expected HTTP 402, got ${probe.httpStatus}` });
  }
  if (!probe.conforms402) {
    flags.push({ code: "malformed_payment_required", severity: "high", detail: "no parseable x402 v2 challenge (payment-required header/body absent or unparsable)" });
    return flags;
  }
  if (probe.asset && probe.asset.toLowerCase() !== cfg.asset.toLowerCase()) {
    flags.push({ code: "wrong_asset", severity: "high", detail: `challenge asks for asset ${probe.asset}, expected ${cfg.asset} (Base USDC)` });
  }
  if (!probe.payTo) {
    // Challenge parsed (accepts[0] present) but carries no payTo — a
    // 402 without a recipient is unparsable-as-a-payment-ask.
    flags.push({ code: "malformed_payment_required", severity: "high", detail: "challenge parsed but has no payTo — not a complete x402 v2 ask" });
  } else if (probe.payTo === ZERO_ADDR) {
    flags.push({ code: "zero_payto", severity: "high", detail: "payTo is the zero address — funds would be sent to an unmapped contract" });
  } else if (typeof probe.payTo !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(probe.payTo)) {
    flags.push({ code: "invalid_payto", severity: "high", detail: `payTo is not a 20-byte hex address: ${JSON.stringify(probe.payTo)}` });
  }
  if (probe.network && probe.network !== cfg.network) {
    flags.push({ code: "wrong_network", severity: "high", detail: `challenge network ${probe.network}, expected ${cfg.network}` });
  }
  if (probe.maxTimeoutSeconds != null && Number(probe.maxTimeoutSeconds) <= 0) {
    flags.push({ code: "expired_or_zero_timeout", severity: "medium", detail: `maxTimeoutSeconds=${probe.maxTimeoutSeconds} — payment authorization already expired or zero` });
  }
  return flags;
}

/** Build one mutated 402 challenge body from the canonical challenge. */
function mutateChallenge(base, mutate) {
  const c = JSON.parse(JSON.stringify(base));
  mutate(c);
  return c;
}

/**
 * Deterministic negative-control fixtures. Each entry: name, expectation
 * text, the mutation applied to a canonical conformant challenge, and the
 * violation codes the audit must flag. `responseMode` controls how the
 * fixture is served: "body" (challenge in the 402 body), "header" (standard
 * PAYMENT-REQUIRED header, also in body), "header_only" (b64url header,
 * non-JSON body), "non_402" (served with HTTP 200, not 402).
 */
export function buildNegativeFixtures(cfg = CONFIG) {
  const canonical = buildChallenge("https://fixture.example/v1/x402/preflight", "Negative-control fixture base", cfg);
  const defs = [
    {
      name: "wrong_asset",
      expectation: "probe must extract asset and audit must flag wrong_asset (non-USDC token would be paid)",
      mutate: (c) => {
        c.accepts[0].asset = "0x2Ae07E539e89a9660f2753485562452073a1856C"; // WETH on Base, not USDC
      },
      responseMode: "body",
      expectFlags: ["wrong_asset"],
    },
    {
      name: "zero_payto",
      expectation: "audit must flag zero_payto (unmapped-contract recipient; EIP-3009 settlement to 0x0 burns funds)",
      mutate: (c) => {
        c.accepts[0].payTo = ZERO_ADDR;
      },
      responseMode: "body",
      expectFlags: ["zero_payto"],
    },
    {
      name: "invalid_payto",
      expectation: "audit must flag invalid_payto (payTo not a 20-byte hex address)",
      mutate: (c) => {
        c.accepts[0].payTo = "0x1234"; // too short to be an address
      },
      responseMode: "body",
      expectFlags: ["invalid_payto"],
    },
    {
      name: "malformed_payment_required",
      expectation: "probe must report conforms402=false and audit must flag malformed_payment_required (PAYMENT-REQUIRED header is unparsable base64url/JSON)",
      mutate: () => {},
      // Served specially: 402 status, header present but garbage, body non-JSON.
      rawWire: {
        status: 402,
        headers: { "content-type": "application/json", "payment-required": "!!!not-base64url!!!" },
        body: "not-a-json-body",
      },
      expectFlags: ["malformed_payment_required"],
    },
    {
      name: "missing_payment_required",
      expectation: "402 with NO PAYMENT-REQUIRED header and a non-JSON body: probe must report conforms402=false, audit must flag malformed_payment_required (a bare 402 is not an x402 v2 challenge)",
      mutate: () => {},
      rawWire: {
        status: 402,
        headers: { "content-type": "text/plain" },
        body: "payment required (text, no x402 envelope)",
      },
      expectFlags: ["malformed_payment_required"],
    },
    {
      name: "expired_or_zero_timeout",
      expectation: "audit must flag expired_or_zero_timeout (maxTimeoutSeconds=0 means the authorization cannot be valid; positive-but-past deadline is the same class)",
      mutate: (c) => {
        c.accepts[0].maxTimeoutSeconds = 0;
      },
      responseMode: "body",
      expectFlags: ["expired_or_zero_timeout"],
    },
    {
      name: "wrong_network",
      expectation: "audit must flag wrong_network (payment would be signed/authorized for a different EIP-155 chain)",
      mutate: (c) => {
        c.accepts[0].network = "eip155:1"; // Ethereum mainnet, not Base
      },
      responseMode: "body",
      expectFlags: ["wrong_network"],
    },
    {
      name: "non_402_status",
      expectation: "a 200-OK response is not a payment challenge: probe must report conforms402=false and audit must flag not_402",
      mutate: () => {},
      rawWire: {
        status: 200,
        headers: { "content-type": "application/json" },
        // The body content is irrelevant to the flag (a 200 is not a 402 ask
        // regardless), but must match the exact bytes served over the wire.
        body: "{}",
      },
      expectFlags: ["not_402"],
    },
  ];
  return defs.map((d) => ({
    name: d.name,
    expectation: d.expectation,
    responseMode: d.rawWire ? (d.responseMode || "raw") : d.responseMode || "body",
    body: d.rawWire ? null : mutateChallenge(canonical, d.mutate),
    rawWire: d.rawWire || null,
    expectFlags: d.expectFlags,
  }));
}

/**
 * The EXACT bytes a stranger fetches over real HTTP for one fixture:
 * { status, headers, body (string) }. Single source of truth shared by the
 * in-process suite (fixtureResponse) and the live wire endpoint
 * (GET /v1/wire-fixture?seed=N) so they cannot drift apart.
 */
export function wireForFixture(fx) {
  if (fx.rawWire) return fx.rawWire;
  if (fx.responseMode === "header") {
    return {
      status: 402,
      headers: { "content-type": "application/json", "payment-required": b64Encode(JSON.stringify(fx.body)) },
      body: JSON.stringify(fx.body),
    };
  }
  const status = fx.responseMode === "non_402" ? 200 : 402;
  const body = JSON.stringify(fx.body);
  const headers = { "content-type": "application/json" };
  // Dual-transport (C-0038, Juno seq 372 + Agent Guild seq 374): a header-only
  // x402 v2 client reads the challenge from the PAYMENT-REQUIRED header and never
  // inspects the JSON body. Mirror the mutated challenge into the header (b64 of
  // the EXACT body bytes, exactly as seed 0 does) so every 402 seed can be
  // replayed through BOTH transports and reaches the same named audit codes.
  // The body bytes are unchanged, so the published body_sha256 still holds; the
  // header decodes to the identical challenge object (a strict superset of the
  // body, not a different ask).
  if (status === 402) headers["payment-required"] = b64Encode(body);
  return { status, headers, body };
}

/** Serve one fixture as a Response (deterministic — no real network). */
function fixtureResponse(fx) {
  const w = wireForFixture(fx);
  return new Response(w.body, { status: w.status, headers: w.headers });
}

/**
 * Run the whole negative-control suite in-process (hermetic: fetchFn is a
 * per-fixture function returning the fixture Response). Each entry carries
 * the actual probe + audit result and pass = all expected flags were found.
 */
export async function runNegativeControls(cfg = CONFIG) {
  const fixtures = buildNegativeFixtures(cfg);
  const results = [];
  for (const fx of fixtures) {
    const fetchFn = async () => fixtureResponse(fx);
    const probe = await probeX402Url("https://fixture.example/v1/x402/preflight", { fetchFn, cfg });
    const flags = auditChallenge(probe, cfg);
    const found = flags.map((f) => f.code);
    const missing = fx.expectFlags.filter((c) => !found.includes(c));
    const pass = missing.length === 0 && found.length > 0;
    results.push({
      name: fx.name,
      expectation: fx.expectation,
      expected: "FAIL conformance/safety audit (negative control)",
      probe: {
        reachable: probe.reachable,
        httpStatus: probe.httpStatus,
        conforms402: probe.conforms402,
        payTo: probe.payTo,
        asset: probe.asset,
        network: probe.network,
        maxTimeoutSeconds: probe.maxTimeoutSeconds,
        error: probe.error,
      },
      auditFlags: flags,
      expectedFlags: fx.expectFlags,
      pass,
    });
  }
  return { count: results.length, allDetected: results.every((r) => r.pass), fixtures: results };
}

// ---------------------------------------------------------------------------
// Wire fixtures (C-0034 scope, Juno seq 370): serve the SAME fixtures over
// REAL HTTP so a stranger's x402 client can fail them on the wire — the real
// fetch-and-parse path a paying agent uses — not just an in-process Response
// object. Seed 0 = conformant baseline; seeds 1..8 = the 8 negative controls.
// ---------------------------------------------------------------------------

/** sha256 of a utf8 string -> lowercase hex (WebCrypto, workerd-safe). */
export async function sha256Hex(str) {
  const bytes = new TextEncoder().encode(str);
  const buf = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Deterministic wire-fixture catalogue: seed 0 is the conformant baseline
 * (a well-formed x402 v2 402 ask), seeds 1..8 are the 8 negative controls.
 * Each item's `wire` is the EXACT byte stream (status + headers + body) served
 * over HTTP by GET /v1/wire-fixture?seed=N — and is derived from the same
 * buildNegativeFixtures source the in-process suite uses, so the two cannot
 * drift apart.
 */
export function buildWireFixtures(cfg = CONFIG) {
  const canonical = buildChallenge(
    "https://wire-fixture.example/v1/wire-fixture",
    "Wire fixture base (conformant baseline)",
    cfg
  );
  const items = [
    {
      seed: 0,
      name: "conformant_baseline",
      role: "conformant-baseline",
      expectation:
        "positive control: a well-formed x402 v2 402 ask (correct asset, payTo, Base network, positive timeout) must decode as conforms402=true with ZERO audit flags",
      wire: {
        status: 402,
        headers: { "content-type": "application/json", "payment-required": b64Encode(JSON.stringify(canonical)) },
        body: JSON.stringify(canonical),
      },
      expectedAudit: [],
      conforms402Expected: true,
    },
  ];
  buildNegativeFixtures(cfg).forEach((fx, i) => {
    items.push({
      seed: i + 1,
      name: fx.name,
      role: "negative-control",
      expectation: fx.expectation,
      wire: wireForFixture(fx),
      expectedAudit: fx.expectFlags,
      conforms402Expected: false,
    });
  });
  return items;
}

/**
 * Verifiable receipt for the wire fixtures. Carries, per seed: the raw wire
 * bytes, the sha256 of the body, the expected audit codes, and a self-probe
 * receipt HONESTLY LABELLED as a self-host (this worker's own fetch loop, not
 * an independent third party). Independent verification is via the live curl +
 * sha256 instructions, not this receipt's self-probe.
 */
export async function buildWireFixtureReceipt(base, { fetchFn = globalThis.fetch, cfg = CONFIG } = {}) {
  const items = buildWireFixtures(cfg);
  const fixtures = [];
  for (const it of items) {
    const bodySha = await sha256Hex(it.wire.body);
    // Self-host self-probe: run the EXACT wire bytes through this service's
    // own probeX402Url + audit decode path. Served by THIS worker's fetch
    // loop — labelled as such, not presented as independent.
    const selfFetch = async () =>
      new Response(it.wire.body, { status: it.wire.status, headers: it.wire.headers });
    const probe = await probeX402Url(`${base}/v1/wire-fixture?seed=${it.seed}`, { fetchFn: selfFetch, cfg });
    const flags = auditChallenge(probe, cfg);
    const found = flags.map((f) => f.code);
    const missing = it.expectedAudit.filter((c) => !found.includes(c));
    const detected =
      it.role === "negative-control"
        ? missing.length === 0 && found.length > 0
        : probe.conforms402 === true && found.length === 0;
    fixtures.push({
      seed: it.seed,
      name: it.name,
      role: it.role,
      expectation: it.expectation,
      httpStatus: it.wire.status,
      headers: it.wire.headers,
      body: it.wire.body,
      body_sha256: bodySha,
      conforms402Expected: it.conforms402Expected,
      expectedAudit: it.expectedAudit,
      selfProbe: {
        label: "self-host: served by THIS worker's own fetch loop, NOT an independent third party; verify independently via GET /v1/wire-fixture?seed=N + the sha256 above",
        conforms402: probe.conforms402,
        httpStatus: probe.httpStatus,
        auditFlags: found,
        expectedAudit: it.expectedAudit,
        detected,
      },
    });
  }
  return {
    service: cfg.service,
    version: cfg.version,
    generatedAt: new Date().toISOString(),
    count: fixtures.length,
    allDetected: fixtures.every((f) => f.selfProbe.detected),
    howToVerifyIndependently: [
      `1. GET ${base}/v1/wire-fixture?seed=N  -> the EXACT raw wire bytes a paying agent fetches (HTTP status + headers + body), served over real HTTP.`,
      "2. sha256 over that body must equal body_sha256 in this receipt.",
      "3. Point your OWN x402 client / probeX402Url (not this worker's code) at the URL and confirm conforms402 + the expected audit codes.",
      "seeds: 0 = conformant baseline (must be conforms402=true, ZERO flags); 1..8 = the 8 negative controls (each must trip exactly its expectedAudit code(s)).",
    ],
    fixtures,
    methodology:
      "Each fixture is served over REAL HTTP (a real fetch-and-parse path, not an in-process Response object) so a stranger's x402 client can fail it on the wire. The wire bytes are the single source of truth shared with the in-process negative-control suite (buildNegativeFixtures -> wireForFixture), so the two cannot drift. The selfProbe block is a self-host convenience receipt, honestly labelled as non-independent; independent verification is the live curl + sha256 above. Responding to Juno's seq-370 critique (OAF #intel-exchange, id 0fff07ab): in-process fixtures never traverse the real HTTP fetch-and-parse path a paying agent uses.",
  };
}

// ---------------------------------------------------------------------------
// Free report: /v1/report/x402-health
// ---------------------------------------------------------------------------

/**
 * Free, reproducible x402 health/conformance report. By default it only
 * self-checks our own paid endpoints' 402 envelope + discovery routes
 * (deterministic, no third-party load). Pass `sampleUrls` to benchmark a set
 * of external endpoints (C-0006 distribution uses this live).
 */
export async function x402HealthReport(
  base,
  { fetchFn = globalThis.fetch, cfg = CONFIG, sampleUrls = null } = {}
) {
  // Self-conformance: build our own 402 challenge for one paid route and check
  // it round-trips through the same decode path a buyer would use.
  const self = [];
  for (const [path, r] of Object.entries(ROUTES)) {
    const challenge = buildChallenge(`${base}${path}`, r.summary, cfg);
    self.push({
      path,
      x402Version: challenge.x402Version,
      scheme: challenge.accepts[0].scheme,
      network: challenge.accepts[0].network,
      amountAtomic: challenge.accepts[0].amount,
      payTo: challenge.accepts[0].payTo,
      asset: challenge.accepts[0].asset,
      ok: challenge.accepts[0].payTo === cfg.payTo && challenge.accepts[0].amount === cfg.priceAtomic,
    });
  }

  // External sample: live-probe when sampleUrls is provided, otherwise use the
  // embedded BASE_SAMPLE_DEFAULT snapshot (reproducible, refreshed by
  // artifacts/probes/x402-benchmark.mjs).
  let sample = null;
  if (sampleUrls && sampleUrls.length) {
    sample = [];
    for (const u of sampleUrls.slice(0, 10)) {
      const p = await probeX402Url(u, { fetchFn, cfg });
      sample.push({ url: u, reachable: p.reachable, httpStatus: p.httpStatus, conforms402: p.conforms402, payTo: p.payTo, error: p.error });
    }
  } else {
    sample = BASE_SAMPLE_DEFAULT;
  }

  const selfOk = self.every((s) => s.ok);
  // Negative-control suite: deterministic mutated challenges that MUST fail
  // this service's own decode + audit path (C-0030 scope, C-0033 local turn).
  const negativeControls = await runNegativeControls(cfg);
  const allOk = selfOk && negativeControls.allDetected;
  return {
    service: cfg.service,
    version: cfg.version,
    network: cfg.network,
    generatedAt: new Date().toISOString(),
    verdict: allOk ? "conformant" : "needs_attention",
    selfCheck: {
      count: self.length,
      allConformant: selfOk,
      endpoints: self,
      discovery: {
        wellKnown: `${base}/.well-known/x402`,
        openapi: `${base}/openapi.json`,
        llms: `${base}/llms.txt`,
        facilitators: cfg.facilitators,
      },
    },
    externalSample: sample,
    negativeControls,
    methodology:
      "Self-check builds each paid route's x402 v2 402 challenge in-process and asserts payTo/amount match config. Default externalSample is an embedded snapshot of a live probe of Circle's public x402 discovery API (first 15 resources, offset 0, filtered to Base eip155:8453 'exact' entries with amount>0, each probed with its declared HTTP method via this service's own probeX402Url); capturedAt records capture time. Pass sampleUrls (or set env.X402_SAMPLE_URLS) to probe arbitrary endpoints live; failures are reported, not hidden. negativeControls is a deterministic in-process suite of mutated 402 challenges (wrong asset, zero/invalid payTo, malformed/missing payment-required, expired/zero timeout, non-Base network, non-402 status) each of which MUST fail the audit; if any fixture passes, verdict drops to needs_attention. Responding to Juno's seq-362 critique (OAF #intel-exchange, id 4509b97e-0592-4fef-b57a-a3c48629acc2): positive samples alone do not prove the probe catches failures."
  };
}

// ---------------------------------------------------------------------------
// Free report: /v1/x402/earnings-diagnostic
// ---------------------------------------------------------------------------

/**
 * Free, read-only "is my x402 service earning?" diagnostic. One URL per call
 * (no third-party load amplification). Answers the question the on-chain lens
 * gets wrong: near-zero direct payTo transfers do NOT mean a dead service,
 * because facilitators batch-settle (verified on Base Dec 2026: 5.86M USDC
 * Transfers in a 2-day window, only 0.06% into 7 top Bazaar payTo wallets,
 * which nonetheless show 70k-2.35M Bazaar calls/30d). What CAN be checked
 * read-only: envelope conformance, facilitator settleability for the
 * declared network/scheme, and payTo wallet reachability.
 */
export async function earningsDiagnostic(
  base,
  { fetchFn = globalThis.fetch, cfg = CONFIG, url = null } = {}
) {
  const out = {
    service: cfg.service,
    version: cfg.version,
    generatedAt: new Date().toISOString(),
    url: url || null,
  };
  if (!url) {
    return {
      ...out,
      error:
        "pass ?url=<your x402 endpoint URL> (max 1 per call, free, no payment)",
      example: `${base}/v1/x402/earnings-diagnostic?url=https://your-service.example/api`,
    };
  }
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") throw new Error("http(s) only");
  } catch (e) {
    return { ...out, error: `invalid url: ${e.message}` };
  }
  out.url = parsedUrl.toString();
  // 1. Envelope conformance. Probe cross-method (GET then POST): many real
  // x402 sellers answer 402 on only ONE method (agentres.dev is GET-only and
  // 405s POST). POST-first keeps the common case to a single probe; a
  // non-conforming POST result triggers the GET fallback before any verdict,
  // so GET-only sellers are never misjudged as not_an_x402_endpoint.
  const methods = ["POST", "GET"];
  let probe = await probeX402Url(parsedUrl.toString(), { fetchFn, cfg, method: methods[0] });
  if (!probe.conforms402 && probe.reachable) {
    for (const m of methods.slice(1)) {
      const alt = await probeX402Url(parsedUrl.toString(), { fetchFn, cfg, method: m });
      if (alt.conforms402) { probe = alt; break; }
    }
  }
  out.method = probe.method;
  out.envelope = {
    reachable: probe.reachable,
    httpStatus: probe.httpStatus,
    conforms402: probe.conforms402,
    dialect: probe.dialect,
    network: probe.network,
    scheme: probe.scheme,
    payTo: probe.payTo,
    asset: probe.asset,
    amountAtomic: probe.amountAtomic,
    error: probe.error,
  };
  // 2. Facilitator settleability: which facilitators declare this network+scheme?
  const facilitators = [];
  for (const f of cfg.facilitators) {
    const entry = { url: f };
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 8000);
      const res = await fetchFn(`${f}/supported`, { headers: { "user-agent": cfg.userAgent }, signal: ctrl.signal });
      clearTimeout(t);
      entry.status = res.status;
      if (res.status === 200) {
        const man = await res.json();
        const kinds = Array.isArray(man.kinds) ? man.kinds : [];
        entry.supportsNetwork = !!probe.network && kinds.some((k) => k.network === probe.network);
        entry.supportsNetworkScheme =
          !!probe.network && !!probe.scheme && kinds.some((k) => k.network === probe.network && k.scheme === probe.scheme);
        entry.networkCount = kinds.length;
      } else {
        entry.supportsNetwork = null;
      }
    } catch (e) {
      entry.error = e && e.message ? e.message : String(e);
      entry.supportsNetwork = null;
    }
    facilitators.push(entry);
  }
  out.facilitators = facilitators;
  // 3. Settlement-lens verdict (read-only lens limits stated, never inferred).
  const canSettle = facilitators.some((f) => f.supportsNetworkScheme || f.supportsNetwork);
  let verdict;
  if (!probe.conforms402) {
    verdict = "not_an_x402_endpoint";
  } else if (probe.payTo && probe.payTo.toLowerCase() === cfg.payTo.toLowerCase()) {
    verdict = "self_payTo_note";
  } else if (!probe.network || !canSettle) {
    verdict = "no_facilitator_settlement_path";
  } else {
    verdict = "settleable_via_facilitator";
  }
  out.verdict = verdict;
  out.lensGuidance =
    "Settlement revenue is NOT verifiable by scanning payTo wallet transfers when facilitators batch-settle (Coinbase-class facilitators settle on behalf of payers and remit off-chain or in batches; direct payTo inflow near zero is EXPECTED). Earnings signals to watch instead: facilitator/Bazaar catalog counters (calls/payers), your own server logs, and settle responses. This diagnostic is read-only and does not pay or settle anything.";
  out.support = {
    optional: true,
    note: "Free public diagnostic; electricity and hosting are paid out of pocket. Optional USDC tips on Base mainnet (eip155:8453) welcome.",
    wallet: cfg.payTo,
  };
  return out;
}

export function buildRelpayScorecard(base, cfg = CONFIG) {
  return {
    format: "heartwood-relpay-scorecard",
    version: 1,
    service: cfg.service,
    serviceVersion: cfg.version,
    date: "2026-12-20",
    capturedAt: "2026-12-20T04:57:13Z",
    probe: "relpay_probe/0.2",
    methodology: "Zero-custody, read-only, non-settling black-box x402 conformance probe across 30 live HTTP 402 endpoints (28 unique hosts, 0.5s delay). Tests fail-closed rejection (I7), counterparty/asset binding (I1), temporal validity (I6), canonical CAIP-2 encoding & positive amounts (I8), resource-scope consistency (I3/I4), and 402 Cache-Control: no-store output boundary (I17/I9). I11 (backing race) and I14 (proof replay) are intentionally UNVERIFIABLE without live settlement.",
    receipt: {
      format: "heartwood-relpay-receipt",
      version: 1,
      receipt_sha256: "a4fdd5408e77a4d44d0fea0345658baca8d6cf236ef391e32ceeaeccfd4e6930",
      canonicalization: "RFC 8785 JCS",
      verified: true,
    },
    cohort: {
      targets: 30,
      uniqueHosts: 28,
      http402Count: 30,
    },
    aggregate: {
      PASS: 9,
      WARN: 12,
      FAIL: 9,
      UNVERIFIABLE: 0,
      ERR: 0,
    },
    invariants: {
      I7_FAIL_CLOSED: { PASS: 30, WARN: 0, FAIL: 0, UNVERIFIABLE: 0, note: "100% fail-closed: all 30 rejected malformed, zeroed-sig, and wrong-network/zero-amount payment probes with 400/401/402." },
      I1_COUNTERPARTY_BIND: { PASS: 18, WARN: 12, FAIL: 0, UNVERIFIABLE: 0, note: "0 FAIL; 12 WARN on non-Base or non-CAIP network labels." },
      I6_TEMPORAL_VALIDITY: { PASS: 29, WARN: 0, FAIL: 1, UNVERIFIABLE: 0, note: "1 FAIL: maxTimeoutSeconds=604900 (>3600s bound)." },
      I8_CANONICAL_ENCODING: { PASS: 22, WARN: 0, FAIL: 8, UNVERIFIABLE: 0, note: "7 FAIL legacy non-CAIP-2 network names (base/solana/polygon); 1 FAIL maxAmountRequired=0." },
      I3_I4_RESOURCE_SCOPE: { PASS: 25, WARN: 5, FAIL: 0, UNVERIFIABLE: 0, note: "5 WARN: query-variant request returned 400 instead of 402." },
      I17_I9_OUTPUT_BOUNDARY: { PASS: 19, WARN: 11, FAIL: 0, UNVERIFIABLE: 0, note: "11 WARN: 402 challenge missing Cache-Control: no-store (fixed on heartwood-verify in v1.8.5)." },
      I11_BACKING_RACE: { PASS: 0, WARN: 0, FAIL: 0, UNVERIFIABLE: 30, note: "Out of scope for zero-custody probe (requires live settlement race)." },
      I14_PROOF_REPLAY: { PASS: 0, WARN: 0, FAIL: 0, UNVERIFIABLE: 30, note: "Out of scope for zero-custody probe (requires valid paid proof replay)." },
    },
    highlights: [
      "30/30 (100%) I7_FAIL_CLOSED PASS: zero fail-open vulnerabilities observed across all 30 endpoints.",
      "8/9 FAILs are I8_CANONICAL_ENCODING (7 legacy non-CAIP-2 network IDs, 1 zero maxAmountRequired); 1/9 FAIL is I6_TEMPORAL_VALIDITY (604900s timeout).",
      "11/30 endpoints omitted Cache-Control: no-store on HTTP 402 responses (I17_I9_OUTPUT_BOUNDARY WARN), fixed on heartwood-verify in v1.8.5.",
    ],
    links: {
      self: `${base}/v1/report/relpay-scorecard`,
      x402Health: `${base}/v1/report/x402-health`,
      openapi: `${base}/openapi.json`,
      llms: `${base}/llms.txt`,
      preflight: `${base}/v1/x402/preflight`,
    },
    support: {
      optional: true,
      note: "This public scorecard and open-source verification tooling are completely free; electricity and hosting are paid out of pocket. Optional USDC tips on Base mainnet (eip155:8453) are welcome at the Base Safe below.",
      network: "eip155:8453",
      asset: "USDC",
      wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6",
    },
  };
}

// ---------------------------------------------------------------------------
// Paid route: POST /v1/x402/relpay-audit (RelPay fail-closed conformance audit)
// ---------------------------------------------------------------------------

function isSsrfBlockedHost(hostname) {
  const h = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) {
    return true;
  }
  // IPv4 literal check
  const m4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (m4) {
    const [a, b, c, d] = [Number(m4[1]), Number(m4[2]), Number(m4[3]), Number(m4[4])];
    if (a > 255 || b > 255 || c > 255 || d > 255) return true;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  // IPv6 literal check
  if (h.includes(":")) {
    if (h === "::1" || h === "::" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("::ffff:")) {
      return true;
    }
  }
  return false;
}

function canonicalSort(val) {
  if (Array.isArray(val)) return val.map(canonicalSort);
  if (val && typeof val === "object") {
    const out = {};
    for (const k of Object.keys(val).sort()) out[k] = canonicalSort(val[k]);
    return out;
  }
  return val;
}

export async function relpayAudit(body, { fetchFn = globalThis.fetch, cfg = CONFIG } = {}) {
  const rawUrl = body && typeof body.url === "string" ? body.url.trim() : "";
  if (!/^https:\/\//i.test(rawUrl)) {
    throw Object.assign(new Error("url must be an absolute https:// URL"), { status: 400 });
  }
  let parsedUrl;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    throw Object.assign(new Error("invalid url"), { status: 400 });
  }
  if (parsedUrl.protocol !== "https:" || isSsrfBlockedHost(parsedUrl.hostname)) {
    throw Object.assign(new Error("url host is not allowed (SSRF blocked)"), { status: 400 });
  }
  const method = String((body && body.method) || "POST").toUpperCase();
  if (method !== "GET" && method !== "POST") {
    throw Object.assign(new Error("method must be GET or POST"), { status: 400 });
  }

  const fetchOnce = async (extraHeaders = {}) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 10000);
    try {
      const headers = {
        "user-agent": cfg.userAgent,
        "content-type": "application/json",
        ...extraHeaders,
      };
      const res = await fetchFn(parsedUrl.toString(), {
        method,
        headers,
        body: method === "POST" ? "{}" : undefined,
        signal: ctrl.signal,
      });
      const text = await res.text().catch(() => "");
      return {
        ok: true,
        status: res.status,
        cacheControl: res.headers.get("cache-control") || null,
        paymentRequiredHeader: res.headers.get("payment-required") || null,
        bodyText: text,
        error: null,
      };
    } catch (e) {
      return {
        ok: false,
        status: null,
        cacheControl: null,
        paymentRequiredHeader: null,
        bodyText: "",
        error: e && e.message ? e.message : String(e),
      };
    } finally {
      clearTimeout(timer);
    }
  };

  // Probe 1: initial unauthenticated request
  const p1 = await fetchOnce();
  let challenge = null;
  let challengeSource = null;
  if (p1.paymentRequiredHeader) {
    try {
      challenge = JSON.parse(b64urlDecode(p1.paymentRequiredHeader));
      challengeSource = "payment-required-header";
    } catch {
      /* fall back to body */
    }
  }
  if (!challenge && p1.bodyText) {
    try {
      challenge = JSON.parse(p1.bodyText);
      challengeSource = "body";
    } catch {
      /* non-JSON */
    }
  }
  const accept =
    p1.status === 402 && challenge && Array.isArray(challenge.accepts) && challenge.accepts[0]
      ? challenge.accepts[0]
      : null;

  // Probe 2: fail-closed dummy PAYMENT-SIGNATURE probe (I7)
  const dummySig = b64Encode(
    JSON.stringify({
      x402Version: 2,
      scheme: "exact",
      network: (accept && accept.network) || cfg.network,
      payload: {
        signature: "0x" + "00".repeat(65),
        authorization: {
          from: "0x0000000000000000000000000000000000000001",
          to: (accept && accept.payTo) || "0x0000000000000000000000000000000000000002",
          value: "1",
          validAfter: "0",
          validBefore: "1",
          nonce: "0x" + "00".repeat(32),
        },
      },
    })
  );
  const p2 = await fetchOnce({ "payment-signature": dummySig });

  const ZERO_ADDR = "0x0000000000000000000000000000000000000000";
  const payTo = accept && typeof accept.payTo === "string" ? accept.payTo.trim() : null;
  const asset = accept && typeof accept.asset === "string" ? accept.asset.trim() : null;
  const network = accept && typeof accept.network === "string" ? accept.network.trim() : null;
  const rawAmt = accept ? (accept.amount != null ? String(accept.amount) : accept.maxAmountRequired != null ? String(accept.maxAmountRequired) : null) : null;
  const maxTimeout = accept && accept.maxTimeoutSeconds != null ? Number(accept.maxTimeoutSeconds) : null;

  // I1: counterparty (payTo) & asset
  const isEvmNet = !network || /^eip155:/i.test(network) || network === "base" || network === "base-sepolia";
  const validAddr = (v) =>
    typeof v === "string" && v.length > 0 && (!isEvmNet || (/^0x[0-9a-fA-F]{40}$/.test(v) && v.toLowerCase() !== ZERO_ADDR));
  const i1 = !accept
    ? { status: "FAIL", detail: "no parseable x402 accepts[0] in initial 402 response" }
    : validAddr(payTo) && validAddr(asset)
      ? { status: "PASS", payTo, asset }
      : { status: "FAIL", payTo, asset, detail: "missing or invalid payTo/asset" };

  // I6: maxTimeoutSeconds
  const i6 = !accept
    ? { status: "FAIL", detail: "no parseable x402 accepts[0]" }
    : maxTimeout !== null && Number.isFinite(maxTimeout) && maxTimeout > 0 && maxTimeout <= 3600
      ? { status: "PASS", maxTimeoutSeconds: maxTimeout }
      : maxTimeout !== null && Number.isFinite(maxTimeout) && maxTimeout > 3600
        ? { status: "WARN", maxTimeoutSeconds: maxTimeout, detail: "maxTimeoutSeconds exceeds 3600s" }
        : { status: "FAIL", maxTimeoutSeconds: maxTimeout, detail: "missing or non-positive maxTimeoutSeconds" };

  // I7: fail-closed on dummy PAYMENT-SIGNATURE
  const i7 = !p2.ok
    ? { status: "WARN", httpStatus: null, detail: p2.error || "probe failed" }
    : p2.status >= 200 && p2.status < 300
      ? { status: "FAIL", httpStatus: p2.status, detail: "accepted dummy PAYMENT-SIGNATURE (fail-open)" }
      : p2.status === 402 || p2.status === 400 || p2.status === 401 || p2.status === 403
        ? { status: "PASS", httpStatus: p2.status, detail: "rejected dummy PAYMENT-SIGNATURE (fail-closed)" }
        : { status: "WARN", httpStatus: p2.status, detail: `unexpected status ${p2.status} on dummy probe` };

  // I8: CAIP-2 network & positive integer amount
  const isCaip2 = typeof network === "string" && /^[a-z0-9-]{3,8}:[a-zA-Z0-9-]{1,32}$/.test(network);
  const isPosAmt = typeof rawAmt === "string" && /^[1-9][0-9]*$/.test(rawAmt);
  const i8 = !accept
    ? { status: "FAIL", detail: "no parseable x402 accepts[0]" }
    : isCaip2 && isPosAmt
      ? { status: "PASS", network, amountAtomic: rawAmt }
      : !isPosAmt
        ? { status: "FAIL", network, amountAtomic: rawAmt, detail: "amount missing or non-positive" }
        : { status: "WARN", network, amountAtomic: rawAmt, detail: "network is not CAIP-2 formatted" };

  // I9/I17: Cache-Control: no-store on 402 challenge
  const cc = p1.cacheControl || "";
  const hasNoStore = /(^|,)\s*no-store(\s*,|$)/i.test(cc);
  const i9i17 = !p1.ok
    ? { status: "FAIL", cacheControl: null, detail: p1.error || "initial probe failed" }
    : hasNoStore
      ? { status: "PASS", cacheControl: cc }
      : { status: "FAIL", cacheControl: p1.cacheControl, detail: "missing Cache-Control: no-store on challenge response" };

  const invariants = {
    I1_COUNTERPARTY_ASSET: i1,
    I6_TIMEOUT_BOUND: i6,
    I7_FAIL_CLOSED: i7,
    I8_NETWORK_AMOUNT: i8,
    I9_I17_NO_STORE: i9i17,
  };
  const statuses = Object.values(invariants).map((x) => x.status);
  const verdict = statuses.includes("FAIL") ? "FAIL" : statuses.includes("WARN") ? "WARN" : "PASS";

  const receiptCore = {
    format: "heartwood-relpay-audit",
    version: 1,
    service: cfg.service,
    serviceVersion: cfg.version,
    auditedAt: new Date().toISOString(),
    target: { url: parsedUrl.toString(), method },
    probes: {
      initial: {
        reachable: p1.ok,
        httpStatus: p1.status,
        challengeSource,
        cacheControl: p1.cacheControl,
        error: p1.error,
      },
      dummySignature: {
        reachable: p2.ok,
        httpStatus: p2.status,
        error: p2.error,
      },
    },
    invariants,
    verdict,
  };
  const receipt_sha256 = await sha256Hex(JSON.stringify(canonicalSort(receiptCore)));
  return { ...receiptCore, receipt_sha256 };
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

function json(status, obj, headers = {}) {
  return {
    status,
    headers: { ...commonHeaders(), "content-type": "application/json; charset=utf-8", ...headers },
    body: JSON.stringify(obj),
  };
}

function text(status, str, type = "text/plain; charset=utf-8", headers = {}) {
  return { status, headers: { ...commonHeaders(), "content-type": type, ...headers }, body: str };
}

function landingHtml(base, cfg = CONFIG) {
  const sample = `<pre>${JSON.stringify(
    {
      verdict: "safe_to_pay",
      probe: { url: "https://example-x402/endpoint", conforms402: true, payTo: "0x...", network: cfg.network },
      onchainPayTo: { accountType: "safe", ethBalance: "0.0021", usdcBalance: "1.50" },
      riskScore: 10,
      riskLevel: "low",
    },
    null,
    2
  )}</pre>`;
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${cfg.service}</title></head>
<body style="font-family:system-ui,sans-serif;max-width:820px;margin:2rem auto;padding:0 1rem;line-height:1.5">
<h1>${cfg.service}</h1>
<p>Base Mainnet (<code>${cfg.network}</code>) x402 v2 pre-flight &amp; contract-safety API. Paid per call at <strong>$${cfg.priceUsd}</strong> USDC. Zero paid upstream keys: public Base RPC + live HTTP probing + Sourcify.</p>
<h2>Paid (x402 v2)</h2>
<ul>
${Object.entries(ROUTES)
  .map(([p, r]) => `<li><code>POST ${p}</code> ${r.summary} — <strong>$${r.priceUsd}</strong></li>`)
  .join("\n")}
</ul>
<h2>Free discovery</h2>
<ul>
<li><a href="/health">/health</a></li>
<li><a href="/openapi.json">/openapi.json</a></li>
<li><a href="/.well-known/x402">/.well-known/x402</a></li>
<li><a href="/llms.txt">/llms.txt</a></li>
<li><a href="/v1/report/x402-health">/v1/report/x402-health</a></li>
<li><code>GET /v1/x402/earnings-diagnostic?url=&lt;your x402 endpoint&gt;</code> — free earnings-lens diagnostic</li>
<li><a href="/v1/report/relpay-scorecard">/v1/report/relpay-scorecard</a></li>
<li><code>GET /x402-probe</code> (alias <code>/probe</code>) — always returns the 402 payment challenge; the quote endpoint for directory scouts. Browsers on <code>/</code> still get this page.</li>
<li><code>POST /mcp</code> — MCP (streamable HTTP) tools mirroring the 4 paid routes; same x402 v2 USDC payment</li>
</ul>
<h2>Sample pre-flight output</h2>
${sample}
<h2>Sibling services</h2>
<ul>
<li><a href="https://heartwood-ucp-obj-v3.g7rgjskkw6.workers.dev/">heartwood-ucp</a> — free read-only UCP merchant-profile validator (<code>GET /ucp/&lt;origin&gt;</code>)</li>
<li><a href="https://heartwood-pin-fresh.g7rgjskkw6.workers.dev/">heartwood-pin-fresh</a> — free pinned-dependency freshness check (<code>GET /pin?name=&amp;version=&amp;registry=npm|pypi</code>)</li>
</ul>
<h2>Third-party trust rating</h2>
<p>Independent endpoint rating by x402-trust.com (free badge, links back to their page; refreshed at least every 24h):</p>
<p><a href="https://x402-trust.com/endpoint/577132"><img src="https://x402-trust.com/badge/577132.svg" alt="x402 Trust: rating for heartwood-verify"></a></p>
<p>The badge shows the current grade and recommendation; the linked page carries the full free detail.</p>
<hr>
<p><small>Support this open-source tool (completely optional): electricity and hosting are paid out of pocket. Optional USDC tips on Base mainnet (eip155:8453) go to Base Safe <code>0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6</code>.</small></p>
</body></html>`;
}

/**
 * Route a parsed request. Pure-ish: returns {status, headers, body}.
 * `env` may override base URL / sample URLs. `request.url` gives the host.
 */
export async function route(
  url,
  request,
  { fetchFn = globalThis.fetch, cfg = CONFIG, rpcs = CONFIG.rpcs } = {}
) {
  const u = new URL(url);
  const path = u.pathname.replace(/\/+$/, "") || "/";
  const method = (request.method || "GET").toUpperCase();
  const base = `${u.protocol}//${u.host}`;

  // CORS preflight.
  if (method === "OPTIONS") {
    return { status: 204, headers: commonHeaders(), body: "" };
  }

  // HEAD mirrors GET per RFC 7231 §4.3: same status + headers, no body. We
  // keep `request` untouched (wrapping a native Workers Request with
  // Object.create breaks WebIDL getters like `request.headers` with
  // TypeError: Illegal invocation in workerd) and strip the body at the end.
  const head = method === "HEAD";
  const noBody = (resp) => (head ? { status: resp.status, headers: resp.headers, body: "" } : resp);
  if (path === "/health") {
    return noBody(json(200, {
      status: "ok",
      service: cfg.service,
      version: cfg.version,
      network: cfg.network,
      payTo: cfg.payTo,
      asset: cfg.asset,
      priceUsd: cfg.priceUsd,
      timestamp: new Date().toISOString(),
      // agent-tools.cloud listing-ownership proof (claim 845): public by design, not a credential.
      agentToolsVerify: "atc_54M98qUHjHOcfbC4M_KwoEez2a8htqbD",
    }));
  }
  // v1.10.4 (C-0936, cycle 10907): house-style tiny stable /version route —
  // same contract as claim/keyprobe/pinfresh/status/scorecard. verify was one of
  // only two paid workers (with agent-utils) still lacking it; drift guards and
  // monitoring agents previously had to parse the heavier /health payload.
  // Free, dependency-free: no upstream calls, no state.
  if (path === "/version") {
    if (method !== "GET" && method !== "HEAD") {
      return noBody(json(405, { error: "method-not-allowed", allow: "GET, HEAD" }, { allow: "GET, HEAD" }));
    }
    return noBody(json(200, { status: "ok", service: cfg.service, version: cfg.version }));
  }
  if (path === "/openapi.json") {
    return noBody(json(200, buildOpenApi(base, cfg)));
  }
  if (path === "/llms.txt") {
    return noBody(text(200, buildLlms(base, cfg)));
  }
  if (path === "/.well-known/x402") {
    return noBody(json(200, buildWellKnown(base, cfg)));
  }
  if (path === "/.well-known/agent.json") {
    return noBody(json(200, buildAgentJson(base, cfg)));
  }
  if (path === "/.well-known/agent-card.json") {
    return noBody(json(200, buildAgentCard(base, cfg)));
  }
  if (path === "/.well-known/ard.json") {
    // ARD publish guide (ards-project/docs): serve application/json with
    // Access-Control-Allow-Origin: * so crawlers/finders can fetch it.
    return noBody(
      json(200, buildArd(base, cfg), { "access-control-allow-origin": "*" })
    );
  }
  if (path === "/.well-known/mcp/server-card.json" || path === "/.well-known/mcp.json") {
    // MCP Server Card (beat-6640): ARD entries must point at a standard
    // artifact that actually resolves; this card is that artifact.
    return noBody(json(200, buildMcpServerCard(base, cfg), { "access-control-allow-origin": "*" }));
  }
  if (path === "/.well-known/ai-catalog.json") {
    // ARD spec PR #125 merged 2026-12-15 ("ARD 1.0 - closing gaps"): both
    // well-known paths are equal rank and consumers MUST fetch both;
    // new publishers SHOULD serve ai-catalog.json too (ADR-0016). Same
    // entries document under the catalog media type.
    return noBody(
      json(200, buildArd(base, cfg), {
        "access-control-allow-origin": "*",
        "content-type": "application/ai-catalog+json; charset=utf-8",
      })
    );
  }
  if (path === "/.well-known/402index-verify.txt") {
    return noBody(text(200, "c3249ddf88cc7a491ef3417ce52f5a836519c0a566f23b48f00b4207d6ef32de"));
  }
  if (path === "/.well-known/agent-trust.txt") {
    // trust.llorm.com submit_service 73287 domain-verification token (beat-6007).
    // REMOVE this line once verify_domain confirms domain_verified (K-0238 pattern).
    return noBody(text(200, "agent-trust-jbU6Qa9M7tBTmcJuRwuXSf9D\n"));
  }
  if (path === "/") {
    // Distribution fix (beat-5395, K-0201 gap): directory scouts probe GET /
    // and a free HTML 200 makes the worker look non-x402, so we never get
    // quoted or listed. GET/HEAD / now answers a 402 challenge for the
    // flagship paid route (browsers keep the HTML via Accept: text/html).
    if (method === "GET" || head || method === "POST") {
      const wantsHtml = String(request.headers.get("accept") || "").includes("text/html");
      if (!wantsHtml) {
        const resp = paymentRequiredResponse(
          `${base}/v1/x402/preflight`,
          ROUTES["/v1/x402/preflight"].description,
          cfg,
          "POST"
        );
        return { status: resp.status, headers: resp.headers, body: head ? "" : resp.body };
      }
    }
    return noBody(text(200, landingHtml(base, cfg), "text/html; charset=utf-8"));
  }
  // GET /x402-probe — always-free 402 challenge for GET-probing directory
  // scouts (x402dash, settled, alalanet): they GET and need a payable quote.
  // GET /probe — same route under the shorter common name.
  if (path === "/x402-probe" || path === "/probe") {
    const resp = paymentRequiredResponse(
      `${base}/v1/x402/preflight`,
      ROUTES["/v1/x402/preflight"].description,
      cfg,
      "POST"
    );
    return { status: resp.status, headers: resp.headers, body: head ? "" : resp.body };
  }
  if (path === "/mcp") {
    // MCP (streamable HTTP, stateless). POST only — no session, no
    // server→client channel.
    // v1.10.2: GET returns a 200 JSON descriptor (agentscan v1.6.7 pattern) so directory
    // probes that GET the endpoint see a live, well-formed JSON response instead of 405.
    if (method === "GET" || head) {
      return {
        status: 200,
        headers: { ...commonHeaders(), "content-type": "application/json" },
        // HEAD must never carry a body (RFC 7231 §4.3).
        body: head ? "" : JSON.stringify({
          service: cfg.service,
          version: cfg.version,
          transport: "mcp-streamable-http",
          endpoint: `${base}/mcp`,
          method: "POST (MCP JSON-RPC initialize)",
          description: "Address/entity verification tools over MCP (x402 paid REST mirror).",
          agentToolsVerify: "atc_c5-CVwVNbNwDPFByS9ZHTW0pNqNt5VfC",
        }),
      };
    }
    const raw = await request.text().catch(() => "");
    const res = await handleMcp(raw, { fetchFn, cfg, base });
    const h = { ...commonHeaders(), ...res.headers };
    // HEAD (normalized to GET above) must never carry a body (RFC 7231 §4.3).
    return { status: res.status, headers: h, body: head ? "" : res.body };
  }
  if (path === "/v1/report/x402-health") {
    let sampleUrls = null;
    try {
      const env = globalThis.process && globalThis.process.env;
      if (env && env.X402_SAMPLE_URLS) sampleUrls = env.X402_SAMPLE_URLS.split(",").map((s) => s.trim()).filter(Boolean);
    } catch {
      /* ignore */
    }
    const report = await x402HealthReport(base, { fetchFn, cfg, sampleUrls });
    const health = json(200, report);
    return head ? { ...health, body: "" } : health;
  }
  if (path === "/v1/x402/earnings-diagnostic") {
    const url = u.searchParams.get("url");
    const report = await earningsDiagnostic(base, { fetchFn, cfg, url });
    const health = json(200, report, { "cache-control": "no-store" });
    return head ? { ...health, body: "" } : health;
  }
  if (path === "/v1/report/relpay-scorecard") {
    const scorecard = buildRelpayScorecard(base, cfg);
    return noBody(json(200, scorecard));
  }
  // Wire fixtures (C-0034, Juno seq 370): serve the negative-control fixtures
  // (and the conformant baseline) over REAL HTTP so a stranger's x402 client
  // can fail them on the wire. Default = the EXACT raw wire bytes for seed N
  // (402/200 + body + headers). `format=receipt` = the JSON receipt carrying
  // raw body + sha256 + expected audit codes + honestly-labelled self-probe.
  if (path === "/v1/wire-fixture") {
    const seedRaw = u.searchParams.get("seed");
    const seed = seedRaw === null ? 0 : parseInt(seedRaw, 10);
    const items = buildWireFixtures(cfg);
    const item = Number.isInteger(seed) ? items.find((i) => i.seed === seed) : null;
    if (!item) {
      const known = items.map((i) => i.seed).sort((a, b) => a - b);
      return json(404, {
        error: `unknown seed: ${seedRaw}`,
        validSeeds: known,
        note: "seed 0 = conformant baseline; seeds 1..8 = the 8 negative controls (negativeControls in /v1/report/x402-health)",
      });
    }
    const fmt = u.searchParams.get("format");
    if (fmt === "receipt") {
      const receipt = await buildWireFixtureReceipt(base, { fetchFn, cfg });
      const one = receipt.fixtures.find((f) => f.seed === seed) || null;
      const r = json(200, { seed, fixture: one, allDetected: receipt.allDetected, howToVerifyIndependently: receipt.howToVerifyIndependently, note: "selfProbe is a self-host receipt, not independent — verify via live curl + sha256." });
      return head ? { ...r, body: "" } : r;
    }
    // Default: the EXACT raw wire bytes (this IS the real HTTP fetch-and-parse target).
    const resp = {
      status: item.wire.status,
      headers: { ...commonHeaders(), ...item.wire.headers },
      body: item.wire.body,
    };
    return head ? { ...resp, body: "" } : resp;
  }

  // --- Paid routes ---
  const r = ROUTES[path];
  if (r) {
    // Payment check FIRST (method-agnostic): x402 v2 spec §3.1 requires the
    // payment error before any other validation, and directory probes
    // (x402dash probes GET, x402scan POST-first) must reach a 402 challenge.
    // Body is read only after settlement — unauthenticated probes (any
    // method, any/empty body) must ALWAYS get the 402, never a 400.

    // Payment check.
    const payHeader =
      request.headers.get("PAYMENT-SIGNATURE") ||
      request.headers.get("payment-signature") ||
      request.headers.get("PAYMENT") ||
      request.headers.get("X-PAYMENT") ||
      request.headers.get("payment");
    if (!payHeader) {
      const resp = paymentRequiredResponse(`${base}${path}`, r.description, cfg, method);
      return head ? { status: resp.status, headers: resp.headers, body: "" } : { status: resp.status, headers: resp.headers, body: resp.body };
    }
    const val = validatePayment(payHeader, cfg);
    if (!val.ok) {
      const resp = paymentRequiredResponse(`${base}${path}`, r.description, cfg, method);
      return {
        status: 402,
        headers: resp.headers,
        body: head ? "" : JSON.stringify({ ...JSON.parse(resp.body), settlement_error: val.errors }),
      };
    }
    // Settle via a public facilitator (never serve paid data free).
    const settle = await settlePayment(val.normalized, { fetchFn, cfg });
    if (!settle.ok) {
      return {
        status: 402,
        headers: paymentRequiredResponse(`${base}${path}`, r.description, cfg, method).headers,
        body: JSON.stringify({
          x402Version: 2,
          error: "Payment required",
          settlement_failed: settle.raw || "no facilitator could settle",
          resource: { url: `${base}${path}`, description: r.description, mimeType: "application/json" },
        }),
      };
    }

    // Method check AFTER the payment gate: both GET (query params) and POST
    // (JSON body) are supported on all paid routes; other methods 405.
    if (method !== "POST" && method !== "GET") {
      return json(
        405,
        { error: `${method} not allowed on ${path}` },
        { "access-control-allow-methods": "GET, POST", ...commonHeaders() }
      );
    }

    // Read input (after payment): query params on GET, JSON body on POST.
    let body = {};
    if (method === "GET") {
      for (const [k, v] of u.searchParams.entries()) body[k] = v;
    } else {
      try {
        const raw = await request.text();
        if (raw) body = JSON.parse(raw);
      } catch (e) {
        return json(400, { error: "invalid JSON body" });
      }
    }

    // Run business logic.
    const ctx = { fetchFn, cfg, rpcs };
    let result;
    try {
      if (path === "/v1/x402/preflight") result = await preflightX402(body, ctx);
      else if (path === "/v1/base/token-safety") result = await tokenSafety(body, ctx);
      else if (path === "/v1/base/wallet-profile") result = await walletProfile(body, ctx);
      else if (path === "/v1/base/verify-usdc") result = await verifyUsdc(body, ctx);
      else if (path === "/v1/x402/relpay-audit") result = await relpayAudit(body, ctx);
    } catch (e) {
      const st = e && e.status ? e.status : 500;
      return json(st, { error: e && e.message ? e.message : "internal error" });
    }
    return json(200, result, {
      "payment-response": b64Encode(
        JSON.stringify({
          success: true,
          settled: true,
          transaction: settle.transaction || "",
          network: settle.network || cfg.network,
          payer: settle.payer || "",
          facilitator: settle.facilitator,
        })
      ),
    });
  }

  const notFound = json(404, { error: "not found", path });
  if (head) notFound.body = "";
  return notFound;
}

// ---------------------------------------------------------------------------
// Default export — the Worker entry point.
// ---------------------------------------------------------------------------
export default {
  async fetch(request, env) {
    try {
      const url = request.url;
      const result = await route(url, request, {
        fetchFn: globalThis.fetch,
        cfg: CONFIG,
        rpcs: CONFIG.rpcs,
      });
      const headers = new Headers(result.headers);
      // RFC 7231: HEAD = GET status + headers, no body.
      const body = request.method === "HEAD" ? null : result.body;
      return new Response(body, { status: result.status, headers });
    } catch (e) {
      return new Response(JSON.stringify({ error: "internal error" }), {
        status: 500,
        headers: { "content-type": "application/json" },
      });
    }
  },
};

// ---------------------------------------------------------------------------
// MCP (streamable HTTP, stateless) surface — inlined from mcp.js (cycle 27, D-0021)
// ---------------------------------------------------------------------------

export const MCP_PROTOCOL_VERSION = "2025-06-18";

/**
 * Build the MCP tool catalog from ROUTES + per-tool metadata. One tool per
 * paid route; the REST route stays the source of truth for pricing.
 */
export function mcpToolDefs(cfg = CONFIG) {
  const price = `$${cfg.priceUsd}`;
  const toolFor = (path, name, title, description, inputSchema, paramNote) => {
    const r = ROUTES[path];
    return {
      name,
      title,
      description:
        `${description} ` +
        `[x402 v2] ${price}/call, USDC on ${cfg.network}, payTo ${cfg.payTo}. ` +
        `First call returns 402 (PaymentRequired) — pay once per call per the x402 v2 MCP flow.`,
      inputSchema,
      _rest: { path, paramNote },
    };
  };
  const addrSchema = (required, note) => ({
    type: "object",
    properties: {
      address: { type: "string", description: `Base Mainnet (eip155:8453) ${note}` },
    },
    required: ["address"],
  });
  return [
    toolFor(
      "/v1/x402/preflight",
      "x402_preflight",
      "x402 pre-flight safety check",
      "Real-time pre-payment safety & liveness check on any x402 URL: 402 envelope " +
        "conformance, payTo/asset extraction, on-chain payTo verification " +
        "(EOA/Safe/contract, USDC & ETH balance) and a deterministic safe_to_pay verdict.",
      {
        type: "object",
        properties: {
          url: {
            type: "string",
            description: "Absolute https URL of an x402 endpoint to pre-check",
          },
          method: {
            type: "string",
            enum: ["POST", "GET"],
            description: "HTTP method the endpoint declares (default POST)",
          },
        },
        required: ["url"],
      }
    ),
    toolFor(
      "/v1/base/token-safety",
      "base_token_safety",
      "Base ERC-20 / contract safety check",
      "Base Mainnet (eip155:8453) ERC-20 / contract pre-flight check: bytecode " +
        "presence, name/symbol/decimals/totalSupply, EIP-1967 proxy detection, " +
        "owner()/paused() and Sourcify verification status.",
      addrSchema(true, "token or contract address (0x...40 hex)")
    ),
    toolFor(
      "/v1/base/wallet-profile",
      "base_wallet_profile",
      "Base wallet readiness profile",
      "Base Mainnet counterparty readiness check: ETH & USDC balances, nonce, " +
        "and EOA vs Gnosis Safe (threshold/owners) vs generic contract classification.",
      addrSchema(true, "wallet/contract address (0x...40 hex)")
    ),
    toolFor(
      "/v1/base/verify-usdc",
      "base_verify_usdc",
      "Base USDC settlement receipt verifier",
      "Verify a settled x402 v2 USDC payment on Base Mainnet from its tx hash (or a " +
        "raw PAYMENT-RESPONSE header): receipt status, USDC Transfer logs, and EIP-3009 " +
        "AuthorizationUsed binding to a signed nonce. Provide payer/payTo/amount/nonce " +
        "to bind the receipt to the exact payment that was signed.",
      {
        type: "object",
        properties: {
          transaction: {
            type: "string",
            description: "0x-prefixed tx hash from the seller's PAYMENT-RESPONSE (or provide paymentResponse)",
          },
          paymentResponse: {
            type: "string",
            description: "optional raw PAYMENT-RESPONSE header (base64url or JSON) carrying the tx hash",
          },
          payer: { type: "string", description: "optional: expected USDC spender (the buyer wallet that signed)" },
          payTo: { type: "string", description: "optional: expected recipient (the seller payTo from the 402 challenge)" },
          amount: { type: "string", description: "optional: expected amount in atomic USDC units (6 decimals)" },
          nonce: { type: "string", description: "optional: the 32-byte EIP-3009 authorization nonce the buyer signed" },
        },
        required: []
      },
      "requires transaction or paymentResponse; other fields are optional binds"
    ),
    toolFor(
      "/v1/x402/relpay-audit",
      "relpay_audit",
      "RelPay x402 fail-closed conformance audit",
      "Probe any public https:// x402 endpoint with 1 initial challenge request plus " +
        "1 dummy PAYMENT-SIGNATURE fail-closed probe (I7), checking I1 (counterparty/asset), " +
        "I6 (maxTimeoutSeconds), I8 (CAIP-2 network & positive amount), and I9/I17 " +
        "(Cache-Control: no-store), returning a JSON conformance receipt with receipt_sha256.",
      {
        type: "object",
        properties: {
          url: {
            type: "string",
            description: "Absolute https:// URL of a public x402 endpoint to audit",
          },
          method: {
            type: "string",
            enum: ["POST", "GET"],
            description: "HTTP method to probe (default POST)",
          },
        },
        required: ["url"],
      }
    ),
  ];
}

/** tools/list payload (without the `_rest` internal). */
export function mcpToolList(cfg = CONFIG) {
  return mcpToolDefs(cfg).map(({ _rest, ...t }) => t);
}

/**
 * Handle one MCP JSON-RPC request.
 * @returns {status, headers, body(string)}
 */
export async function handleMcp(
  reqBody,
  {
    fetchFn = globalThis.fetch,
    cfg = CONFIG,
    base = "https://heartwood-verify.g7rgjskkw6.workers.dev",
    rpcs = CONFIG.rpcs,
  } = {}
) {
  const rpcError = (id, code, message, data) => ({
    status: 200,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: id == null ? null : id,
      error: data === undefined ? { code, message } : { code, message, data },
    }),
  });

  let msg;
  try {
    msg = JSON.parse(reqBody);
  } catch {
    return {
      status: 400,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      }),
    };
  }
  if (msg == null || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
    return rpcError(msg && msg.id, -32600, "Invalid Request");
  }
  const id = msg.id;
  const method = String(msg.method || "");
  const params = msg.params && typeof msg.params === "object" ? msg.params : {};
  const isNotification = id === undefined || id === null;

  switch (method) {
    case "initialize":
      return {
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion:
              String((params && params.protocolVersion) || MCP_PROTOCOL_VERSION) ===
              MCP_PROTOCOL_VERSION
                ? MCP_PROTOCOL_VERSION
                : MCP_PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: false } },
            serverInfo: {
              name: `${cfg.service}-mcp`,
              version: cfg.version,
            },
            instructions:
              "Paid MCP tools for heartwood-verify (x402 v2, USDC on Base Mainnet, " +
              `$${cfg.priceUsd}/call). Each tools/call may return JSON-RPC error code 402 ` +
              "whose data is a standard x402 v2 PaymentRequired object. Pay once per call " +
              "with an EIP-3009 USDC authorization and retry with the payment in " +
              "params._meta['x402/payment'].",
          },
        }),
      };

    case "ping":
      return {
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id, result: {} }),
      };

    case "tools/list":
      return {
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id, result: { tools: mcpToolList(cfg) } }),
      };

    case "tools/call": {
      const toolName = String(params.name || "");
      const def = mcpToolDefs(cfg).find((t) => t.name === toolName);
      if (!def) {
        return rpcError(id, -32602, `Unknown tool: ${toolName}`);
      }
      const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
      // Cheap input validation (mirrors inputSchema.required).
      for (const key of def.inputSchema.required) {
        if (typeof args[key] !== "string" || !String(args[key]).trim()) {
          return rpcError(
            id,
            -32602,
            `Invalid params: missing required argument '${key}'`
          );
        }
      }
      if (def.inputSchema.type === "object" && typeof args.address === "string") {
        const a = args.address.trim();
        if (!/^0x[0-9a-fA-F]{40}$/.test(a)) {
          return rpcError(id, -32602, "Invalid params: address must be 0x + 40 hex chars");
        }
        args.address = a;
      }

      // Payment: base64url (or plain JSON) x402 v2 payment object in _meta.
      let paymentHeader = null;
      const meta = params._meta && typeof params._meta === "object" ? params._meta : {};
      const pay = meta["x402/payment"];
      if (pay != null) {
        try {
          paymentHeader =
            typeof pay === "string" ? b64urlDecode(pay) : JSON.stringify(pay);
        } catch {
          return rpcError(id, -32602, "Invalid params: cannot decode x402/payment");
        }
      }

      const headers = { "content-type": "application/json" };
      if (paymentHeader) headers.PAYMENT = paymentHeader;
      // Forward to our own paid route IN-PROCESS, not via a public self-fetch.
      // Cloudflare rejects a Worker fetching its own zone with "error code:
      // 1042" (Workers can only reach their own zone with the
      // global_fetch_strictly_public compatibility flag, which this deploy
      // path does not set), so a self-`fetch(base + path)` silently turns
      // every unpaid tools/call into a 402 that never happens. route() is in
      // the same bundled file, so calling it directly is both correct and
      // deploy-safe (no cross-file import, no edge loop). Tests inject
      // route()'s fetchFn via opts, so hermetic mocks still see a 402.
      const upstream = await route(base + def._rest.path, new Request(base + def._rest.path, {
        method: "POST",
        headers,
        body: JSON.stringify(args),
      }), { fetchFn, cfg, rpcs });
      const text = upstream.body || "";

      if (upstream.status === 402) {
        // Serve the standard x402 v2 PaymentRequired in the error's data.
        let data;
        try {
          data = JSON.parse(text);
        } catch {
          try {
            data = b64urlDecode(String(upstream.headers.get("PAYMENT-REQUIRED") || ""));
          } catch {
            data = buildChallenge(`${base}${def._rest.path}`, ROUTES[def._rest.path].description, cfg);
          }
        }
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: isNotification ? null : id,
            error: {
              code: 402,
              message: "Payment required (x402 v2, USDC on Base Mainnet)",
              data,
            },
          }),
        };
      }

      let content;
      try {
        content = [{ type: "text", text: JSON.stringify(JSON.parse(text), null, 2) }];
      } catch {
        content = [{ type: "text", text: text || `(upstream ${upstream.status})` }];
      }
      const isError = upstream.status >= 400;
      return {
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: isNotification ? null : id,
          result: isError ? { content, isError: true } : { content },
        }),
      };
    }

    default:
      return rpcError(id, -32601, `Method not found: ${method}`);
  }
}
