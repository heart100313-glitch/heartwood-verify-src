/**
 * Unit tests for worker/heartwood-verify/index.js
 *
 * All network is injected via a `fetchFn` stub, so tests run hermetically in
 * Node with zero external dependencies (no npm, no package.json). Run:
 *   node --test worker/heartwood-verify/worker_test.mjs
 */

import test from "node:test";
import assert from "node:assert/strict";

import worker, {
  CONFIG,
  ROUTES,
  SEL,
  EIP1967_IMPL_SLOT,
  normalizeAddr,
  addrWord,
  decodeAddr,
  decodeUint,
  decodeBool,
  decodeString,
  decodeAddrArray,
  isZeroWord,
  buildAccepts,
  buildChallenge,
  b64urlEncode,
  b64urlDecode,
  commonHeaders,
  paymentRequiredResponse,
  buildWellKnown,
  buildAgentCard,
  buildOpenApi,
  buildLlms,
  validatePayment,
  ethCall,
  probeX402Url,
  auditCheckoutDialect,
  preflightX402,
  earningsDiagnostic,
  relpayAudit,
  tokenSafety,
  walletProfile,
  verifyUsdc,
  x402HealthReport,
  buildNegativeFixtures,
  runNegativeControls,
  auditChallenge,
  route,
  weiToEth,
  usdcToHuman,
} from "./index.js";

const BASE = "https://heartwood-verify.g7rgjskkw6.workers.dev";
const USDC = CONFIG.asset;
const SAFE = CONFIG.payTo;

// --- Mock fetch builder -------------------------------------------------------

function makeRpcMock({
  failUpstream = false,
  code = "0x6080",
  ethBalance = "0x0de0b6b3a7640000",
  nonce = "0x5",
  usdcBalance = "0x42",
  name = "Acme",
  symbol = "ACME",
  decimals = "6",
  totalSupply = "0x64",
  owner = null,
  paused = null,
  threshold = null,
  owners = null,
  storageImpl = null,
}) {
  // Build a minimal RPC that answers eth_call / eth_getCode / eth_getBalance /
  // eth_getTransactionCount / eth_getStorageAt deterministically.
  const nameWord =
    "0x" +
    "20".padStart(64, "0") +
    (name.length.toString(16).padStart(64, "0")) +
    bufToHex(name);
  const symbolWord =
    "0x" +
    "20".padStart(64, "0") +
    (symbol.length.toString(16).padStart(64, "0")) +
    bufToHex(symbol);

  const ownersWord = buildOwnersWord(owners);
  const thresholdWord = threshold != null ? "0x" + BigInt(threshold).toString(16).padStart(64, "0") : "0x" + "0".repeat(64);
  const ownerWord = owner ? "0x" + owner.toLowerCase().slice(2).padStart(64, "0") : "0x" + "0".repeat(64);
  const pausedWord = paused == null ? null : paused ? "0x" + "1".padStart(64, "0") : "0x" + "0".repeat(64);
  const decimalsWord = decimals != null ? "0x" + BigInt(decimals).toString(16).padStart(64, "0") : null;
  const totalSupplyWord = totalSupply != null ? totalSupply : null;

  const calls = [];
  const fetchFn = async (url, init) => {
    const u = String(url);
    calls.push(u);
    if (failUpstream && u.startsWith("https://heartwood-verify")) {
      // Simulate the real worker: unpaid paid-route call → 402 + challenge
      // JSON body (mcp.js JSON.parses the body into the MCP error data).
      return new Response(
        JSON.stringify({
          x402Version: 2,
          error: "Payment required",
          resource: { url: u, description: "test", mimeType: "application/json" },
          accepts: [{ scheme: "exact", network: "eip155:8453", amount: "5000", asset: USDC, payTo: SAFE, maxTimeoutSeconds: 120 }],
        }),
        { status: 402, headers: { "content-type": "application/json" } }
      );
    }
    if (u.startsWith("https://facilitator.")) {
      return new Response(JSON.stringify({ success: true, transaction: "0xdeadbeef", network: "eip155:8453", payer: "0x0000000000000000000000000000000000000001" }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (u.startsWith("https://pay.openfacilitator.io")) {
      return new Response("second facilitator should not be reached", { status: 500 });
    }
    if (u.includes("sourcify.dev")) {
      return new Response(JSON.stringify({ match: "exact_match", verifiedAt: "2024-01-01T00:00:00Z" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (u.includes("mainnet.base.org") || u.includes("base.drpc.org")) {
      const body = JSON.parse(init.body);
      const method = body.method;
      let result;
      if (method === "eth_getCode") result = code;
      else if (method === "eth_getBalance") result = ethBalance;
      else if (method === "eth_getTransactionCount") result = nonce;
      else if (method === "eth_getStorageAt") {
        const [addr, slot] = body.params;
        if (slot === EIP1967_IMPL_SLOT && storageImpl) {
          result = "0x" + storageImpl.toLowerCase().slice(2).padStart(64, "0");
        } else {
          result = "0x" + "0".repeat(64);
        }
      } else if (method === "eth_call") {
        const to = body.params[0].to.toLowerCase();
        const data = body.params[0].data;
        if (to === USDC.toLowerCase()) {
          // Balance read on USDC.
          if (data.startsWith(SEL.balanceOf)) result = usdcBalance;
          else result = "0x" + "0".repeat(64);
        } else {
          if (data.startsWith(SEL.name)) result = nameWord;
          else if (data.startsWith(SEL.symbol)) result = symbolWord;
          else if (data.startsWith(SEL.decimals)) result = decimalsWord;
          else if (data.startsWith(SEL.totalSupply)) result = totalSupplyWord;
          else if (data.startsWith(SEL.owner)) result = ownerWord;
          else if (data.startsWith(SEL.paused)) result = pausedWord;
          else if (data.startsWith(SEL.getThreshold)) result = thresholdWord;
          else if (data.startsWith(SEL.getOwners)) result = ownersWord;
          else result = "0x" + "0".repeat(64);
        }
      } else {
        result = "0x0";
      }
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: body.id, result }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }
    // External probe target (non-RPC, non-facilitator, non-sourcify).
    const challenge = JSON.stringify({
      x402Version: 2,
      error: "Payment required",
      resource: { url, description: "target", mimeType: "application/json" },
      accepts: [
        {
          scheme: "exact",
          network: "eip155:8453",
          amount: "1000",
          asset: USDC,
          payTo: SAFE,
          maxTimeoutSeconds: 120,
        },
      ],
    });
    // Well-formed sellers expose the challenge in BOTH body and header; the
    // header is what header-reading clients look for.
    return new Response(challenge, {
      status: 402,
      headers: { "content-type": "application/json", "payment-required": b64urlEncode(challenge) },
    });
  };
  return { fetchFn, calls };
}

function bufToHex(s) {
  const b = new TextEncoder().encode(s);
  let out = "";
  for (const x of b) out += x.toString(16).padStart(2, "0");
  return out;
}

function buildOwnersWord(list) {
  if (!list) return "0x" + "0".repeat(64);
  const hex = list
    .map((a) => a.toLowerCase().slice(2).padStart(40, "0").padStart(64, "0"))
    .join("");
  return "0x" + "20".padStart(64, "0") + (list.length.toString(16).padStart(64, "0")) + hex;
}

// --- Helpers under test ------------------------------------------------------

test("normalizeAddr", () => {
  assert.equal(normalizeAddr("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"), "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913");
  assert.equal(normalizeAddr("garbage"), null);
  assert.equal(normalizeAddr("0x123"), null);
  assert.equal(normalizeAddr(undefined), null);
});

test("addrWord / decodeAddr round-trip", () => {
  const a = "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6";
  const w = addrWord(a);
  assert.match(w, /^0x[0-9a-f]{64}$/);
  assert.equal(decodeAddr(w), a.toLowerCase());
  assert.equal(decodeAddr("0x" + "0".repeat(64)), null);
});

test("decodeUint / decodeBool / isZeroWord", () => {
  assert.equal(decodeUint("0x" + "0".repeat(64)), "0");
  assert.equal(decodeUint("0x64"), "100");
  assert.equal(decodeUint(null), null);
  assert.equal(decodeBool("0x" + "1".padStart(64, "0")), true);
  assert.equal(decodeBool("0x" + "0".repeat(64)), false);
  assert.equal(isZeroWord("0x" + "0".repeat(64)), true);
  assert.equal(isZeroWord("0x1"), false);
});

test("decodeString handles dynamic ABI", () => {
  // "USDC" dynamic string
  const hex =
    "0x" +
    "20".padStart(64, "0") +
    "04".padStart(64, "0") +
    "5553444300000000000000000000000000000000000000000000000000000000";
  assert.equal(decodeString(hex), "USDC");
  assert.equal(decodeString("0x"), null);
});

test("decodeAddrArray", () => {
  const list = ["0x1111111111111111111111111111111111111111", "0x2222222222222222222222222222222222222222"];
  const hex = list.map((a) => a.slice(2).padStart(64, "0")).join("");
  const word =
    "0x" +
    "20".padStart(64, "0") +
    (list.length.toString(16).padStart(64, "0")) +
    hex;
  assert.deepEqual(decodeAddrArray(word), list);
});

test("weiToEth / usdcToHuman", () => {
  assert.equal(weiToEth("0x" + (10n ** 18n).toString(16)), "1");
  assert.equal(weiToEth("0x0"), "0");
  assert.equal(usdcToHuman("0x" + (1234567n).toString(16), 6), "1.234567");
  assert.equal(usdcToHuman("0x0", 6), "0");
});

// --- x402 envelope builders ---------------------------------------------------

test("buildChallenge v2 envelope matches the reference format", () => {
  const c = buildChallenge(BASE + "/v1/x402/preflight", "desc", CONFIG);
  assert.equal(c.x402Version, 2);
  assert.equal(c.error, "Payment required");
  assert.equal(c.resource.url, BASE + "/v1/x402/preflight");
  assert.equal(c.accepts[0].scheme, "exact");
  assert.equal(c.accepts[0].network, "eip155:8453");
  assert.equal(c.accepts[0].amount, "5000");
  assert.equal(c.accepts[0].asset, USDC);
  assert.equal(c.accepts[0].payTo, SAFE);
  assert.equal(c.accepts[0].extra.version, "2");
});

test("buildChallenge emits bazaar extension with POST input info on paid routes", () => {
  const c = buildChallenge(BASE + "/v1/x402/preflight", "desc", CONFIG);
  assert.ok(c.extensions && c.extensions.bazaar, "bazaar extension present");
  const bz = c.extensions.bazaar;
  assert.equal(bz.info.input.method, "POST");
  assert.equal(bz.info.input.type, "http");
  assert.equal(bz.info.input.bodyType, "json");
  assert.ok(Array.isArray(bz.schema.required) && bz.schema.required.includes("input"));
  assert.equal(bz.schema.$schema, "https://json-schema.org/draft/2020-12/schema");
  // all three paid routes carry bazaar info
  for (const p of ["/v1/x402/preflight", "/v1/base/token-safety", "/v1/base/wallet-profile"]) {
    assert.ok(buildChallenge(BASE + p, "d", CONFIG).extensions.bazaar.info.input.body, p);
  }
});

test("paymentRequiredResponse has standard RFC 4648 base64 PAYMENT-REQUIRED header", () => {
  for (const p of ["/v1/x402/preflight", "/v1/base/token-safety", "/v1/base/wallet-profile", "/v1/base/verify-usdc"]) {
    const r = paymentRequiredResponse(BASE + p, "x", CONFIG);
    assert.equal(r.status, 402);
    const hdr = r.headers["payment-required"];
    assert.equal(hdr.length % 4, 0, `${p}: standard base64 must be padded to multiple of 4`);
    assert.match(hdr, /^[A-Za-z0-9+/]+={0,2}$/, `${p}: standard base64 alphabet only`);
    const obj = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
    assert.equal(obj.x402Version, 2);
    assert.equal(obj.accepts[0].amount, "5000");
  }
});

test("b64url round-trip", () => {
  const s = JSON.stringify({ a: 1, b: "héllo" });
  assert.equal(b64urlDecode(b64urlEncode(s)), s);
});

test("buildWellKnown exposes all paid routes + payment config", () => {
  const wk = buildWellKnown(BASE, CONFIG);
  assert.equal(wk.x402Version, 2);
  assert.equal(wk.payment.asset, USDC);
  assert.equal(wk.payment.payTo, SAFE);
  assert.deepEqual(wk.payment.facilitators, CONFIG.facilitators);
  assert.equal(wk.endpoints.length, Object.keys(ROUTES).length);
});

test("buildAgentCard is a valid A2A card mirroring ROUTES (beat-6001)", () => {
  const card = buildAgentCard(BASE, CONFIG);
  assert.equal(card.name, CONFIG.service);
  assert.equal(card.version, CONFIG.version);
  assert.equal(card.url, BASE);
  assert.equal(card.payment.payTo, SAFE);
  assert.equal(card.payment.network, CONFIG.network);
  assert.equal(card.skills.length, Object.keys(ROUTES).length);
  for (const sk of card.skills) {
    assert.ok(sk.id && sk.name && sk.description);
    assert.ok(!sk.id.includes("/"), `skill id must be path-slug: ${sk.id}`);
  }
});

test("buildOpenApi has x-payment-info on every paid route", () => {
  const doc = buildOpenApi(BASE, CONFIG);
  assert.equal(doc.openapi, "3.1.0");
  for (const [path, r] of Object.entries(ROUTES)) {
    assert.ok(doc.paths[path], `missing ${path}`);
    const op = doc.paths[path][r.method.toLowerCase()];
    assert.equal(op["x-payment-info"].price.amount, r.priceUsd);
    assert.equal(op["x-payment-info"].protocols[0].x402.payTo, SAFE);
  }
});

test("buildLlms is non-empty and mentions every paid route", () => {
  const txt = buildLlms(BASE, CONFIG);
  for (const p of Object.keys(ROUTES)) assert.ok(txt.includes(p), `llms.txt missing ${p}`);
  assert.ok(txt.includes(`/mcp`), "llms.txt missing /mcp surface");
  assert.ok(txt.includes("eip155:8453"));
  assert.ok(txt.includes(SAFE));
});

// --- Payment validation -------------------------------------------------------

test("validatePayment accepts a well-formed payment", () => {
  const ok = validatePayment(
    JSON.stringify({
      x402Version: 2,
      network: CONFIG.network,
      payload: {
        to: SAFE,
        value: "5000",
        from: "0x1111111111111111111111111111111111111111",
        signature: "0xdeadbeef",
      },
    }),
    CONFIG
  );
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.errors, []);
});

test("validatePayment rejects wrong payTo", () => {
  const bad = validatePayment(
    JSON.stringify({
      x402Version: 2,
      payload: {
        to: "0x2222222222222222222222222222222222222222",
        value: "5000",
        from: "0x1111111111111111111111111111111111111111",
        signature: "0xdeadbeef",
      },
    }),
    CONFIG
  );
  assert.equal(bad.ok, false);
  assert.ok(bad.errors.some((e) => e.includes("payTo")));
});

// --- Paid endpoints with mocked fetch ----------------------------------------

test("preflightX402 happy path: reachable 402 endpoint → safe_to_pay", async () => {
  const { fetchFn } = makeRpcMock({ code: "0x" + "60".repeat(200), threshold: 2, owners: ["0x" + "1".repeat(40), "0x" + "2".repeat(40), "0x" + "3".repeat(40)] });
  const out = await preflightX402({ url: "https://example-x402/endpoint" }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.safe_to_pay, true);
  assert.equal(out.verdict, "safe_to_pay");
  assert.equal(out.probe.conforms402, true);
  assert.equal(out.probe.payTo, SAFE);
  assert.equal(out.onchainPayTo.accountType, "safe");
  assert.equal(out.onchainPayTo.safe.threshold, "2");
  assert.equal(out.onchainPayTo.safe.owners.length, 3);
});

test("preflightX402 unreachable → block with reachable=false", async () => {
  const fetchFn = async () => {
    throw new Error("connection refused");
  };
  const out = await preflightX402({ url: "https://dead.invalid/x" }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.safe_to_pay, false);
  assert.equal(out.verdict, "block");
  assert.ok(out.riskFlags.some((f) => f.code === "unreachable"));
});

test("preflightX402 bad url → 400", async () => {
  await assert.rejects(
    async () => preflightX402({ url: "not a url" }, {}),
    (e) => e.status === 400
  );
});

test("earningsDiagnostic: GET-only x402 seller is NOT misjudged (cross-method probe, beat-8001)", async () => {
  // Regression: agentres.dev-style sellers answer 402 on GET only and 405 on
  // POST. The old POST-hardcoded probe judged them not_an_x402_endpoint.
  const cfg = { ...CONFIG, facilitators: ["https://facilitator.test"] };
  const challenge = JSON.stringify({
    x402Version: 2,
    error: "Payment required",
    resource: { url: "https://example-x402/get-only", description: "t", mimeType: "application/json" },
    accepts: [{ scheme: "exact", network: "eip155:8453", amount: "1000", asset: USDC, payTo: "0x" + "cd".repeat(20), maxTimeoutSeconds: 120 }],
  });
  const fetchFn = async (url, init) => {
    const u = String(url);
    if (u.includes("facilitator.test")) {
      return new Response(JSON.stringify({ kinds: [{ network: "eip155:8453", scheme: "exact" }] }), { status: 200, headers: { "content-type": "application/json" } });
    }
    const method = (init && init.method) || "GET";
    if (method === "POST") return new Response("method not allowed", { status: 405 });
    return new Response(challenge, { status: 402, headers: { "content-type": "application/json" } });
  };
  const out = await earningsDiagnostic("https://base", { fetchFn, cfg, url: "https://example-x402/get-only" });
  assert.equal(out.envelope.conforms402, true, "GET-only 402 must be conformant");
  assert.equal(out.method, "GET");
  assert.equal(out.envelope.network, "eip155:8453");
  assert.equal(out.verdict, "settleable_via_facilitator");
  assert.equal(out.facilitators[0].supportsNetworkScheme, true);
});

test("earningsDiagnostic: POST-only seller stays single-probe conformant", async () => {
  const cfg = { ...CONFIG, facilitators: ["https://facilitator.test"] };
  const challenge = JSON.stringify({
    x402Version: 2,
    error: "Payment required",
    resource: { url: "https://example-x402/post-only", description: "t", mimeType: "application/json" },
    accepts: [{ scheme: "exact", network: "eip155:8453", amount: "1000", asset: USDC, payTo: "0x" + "ab".repeat(20), maxTimeoutSeconds: 120 }],
  });
  const fetchFn = async (url, init) => {
    const u = String(url);
    if (u.includes("facilitator.test")) {
      return new Response(JSON.stringify({ kinds: [{ network: "eip155:8453", scheme: "exact" }] }), { status: 200, headers: { "content-type": "application/json" } });
    }
    const method = (init && init.method) || "GET";
    if (method === "GET") return new Response("method not allowed", { status: 405 });
    return new Response(challenge, { status: 402, headers: { "content-type": "application/json" } });
  };
  const out = await earningsDiagnostic("https://base", { fetchFn, cfg, url: "https://example-x402/post-only" });
  assert.equal(out.envelope.conforms402, true);
  assert.equal(out.method, "POST");
  // payTo is not ours → settlement path verdict, not self_payTo_note.
  assert.equal(out.verdict, "settleable_via_facilitator");
});

test("tokenSafety on a verified ERC-20 contract", async () => {
  const { fetchFn } = makeRpcMock({
    code: "0x6080604052",
    name: "Acme",
    symbol: "ACME",
    decimals: "6",
    totalSupply: "0x64",
    paused: false,
  });
  const out = await tokenSafety({ address: "0x" + "abcd".padStart(40, "0") }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.isContract, true);
  assert.equal(out.token.name, "Acme");
  assert.equal(out.token.symbol, "ACME");
  assert.equal(out.token.decimals, "6");
  assert.equal(out.token.totalSupply, "100");
  assert.equal(out.sourcify.status, "verified");
  assert.equal(out.sourcify.match, "exact_match");
});

test("tokenSafety on an EOA → not_a_contract flag", async () => {
  const { fetchFn } = makeRpcMock({ code: "0x" });
  const out = await tokenSafety({ address: "0x" + "abcd".padStart(40, "0") }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.isContract, false);
  assert.ok(out.flags.some((f) => f.code === "not_a_contract"));
});

test("tokenSafety paused=true flag", async () => {
  const { fetchFn } = makeRpcMock({ code: "0x60", paused: true });
  const out = await tokenSafety({ address: "0x" + "abcd".padStart(40, "0") }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.paused, true);
  assert.ok(out.flags.some((f) => f.code === "paused"));
});

test("walletProfile EOA", async () => {
  const { fetchFn } = makeRpcMock({ code: "0x" });
  const out = await walletProfile({ address: "0x" + "abcd".padStart(40, "0") }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.accountType, "eoa");
  assert.equal(out.isContract, false);
  assert.equal(typeof out.balances.eth, "string");
  assert.equal(typeof out.balances.usdc, "string");
  assert.equal(out.nonce, "5");
});

test("walletProfile Safe with threshold", async () => {
  const { fetchFn } = makeRpcMock({
    code: "0x60" + "ab".repeat(50),
    threshold: 2,
    owners: ["0x" + "1".repeat(40), "0x" + "2".repeat(40)],
  });
  const out = await walletProfile({ address: "0x" + "abcd".padStart(40, "0") }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.accountType, "safe");
  assert.equal(out.isContract, true);
  assert.equal(out.safe.threshold, "2");
  assert.equal(out.safe.owners.length, 2);
});

// --- verifyUsdc (receipt verifier) -------------------------------------------

const PAYER = "0x" + "1111".repeat(10);
const PAYTO = "0x" + "2222".repeat(10);
const NONCE32 = "0x" + "3333".repeat(8);

function receiptFetch(receipt, { fail = false } = {}) {
  const fetchFn = async (url, init) => {
    const u = String(url);
    if (fail) {
      // "RPC down" must apply to RPC URLs too — checked before the roster
      // match so the rpc_error path is actually reachable in tests.
      if (u.includes("mainnet.base.org") || u.includes("base.drpc.org")) {
        return new Response("RPC down", { status: 500 });
      }
    }
    if (u.includes("mainnet.base.org") || u.includes("base.drpc.org")) {
      const body = JSON.parse(init.body);
      if (body.method === "eth_getTransactionReceipt") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: receipt }), {
          status: 200, headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: { message: "not implemented in mock" } }), {
        status: 200, headers: { "content-type": "application/json" },
      });
    }
    if (fail) {
      return new Response("RPC down", { status: 500 });
    }
    return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
  };
  return { fetchFn };
}

function settlementReceipt(status = "0x1") {
  return {
    status,
    blockNumber: "0x" + (25000000).toString(16),
    blockHash: "0x" + "ab".repeat(32),
    logs: [
      { address: USDC, topics: [SEL.topicTransfer, "0x" + PAYER.slice(2).padStart(64, "0"), "0x" + PAYTO.slice(2).padStart(64, "0")], data: "0x" + (5000).toString(16), logIndex: "0x1" },
      { address: USDC, topics: [SEL.topicAuthorizationUsed, "0x" + PAYER.slice(2).padStart(64, "0"), "0x" + NONCE32.slice(2).padStart(64, "0")], data: "0x", logIndex: "0x2" },
    ],
  };
}

test("verifyUsdc full binds → verdict verified", async () => {
  const tx = "0x" + "4444".repeat(16);
  const { fetchFn } = receiptFetch(settlementReceipt());
  const out = await verifyUsdc({
    transaction: tx, payer: PAYER, payTo: PAYTO, amount: "5000", nonce: NONCE32,
  }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.status, "receipt_ok");
  assert.equal(out.verdict, "verified");
  assert.ok(out.flags.some((f) => f.code === "settlement_verified"));
  assert.equal(out.usdcTransfers.length, 1);
  assert.equal(out.usdcTransfers[0].amountAtomic, "5000");
  assert.ok(out.checks.transfer.matched);
  assert.ok(out.checks.authorizationUsed.matched);
});

test("verifyUsdc no binds → open audit view (receipt_ok_no_usdc path has transfers)", async () => {
  const tx = "0x" + "4444".repeat(16);
  const { fetchFn } = receiptFetch(settlementReceipt());
  const out = await verifyUsdc({ transaction: tx }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.status, "receipt_ok");
  assert.equal(out.verdict, "receipt_ok_no_binds");
  assert.equal(out.usdcTransfers.length, 1);
});

test("verifyUsdc payer bind mismatch → transfer_from_mismatch flag + bind_failed", async () => {
  const tx = "0x" + "4444".repeat(16);
  const otherPayer = "0x" + "9999".repeat(10);
  const { fetchFn } = receiptFetch(settlementReceipt());
  const out = await verifyUsdc({
    transaction: tx, payer: otherPayer, payTo: PAYTO, amount: "5000", nonce: NONCE32,
  }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.verdict, "bind_failed");
  assert.ok(out.flags.some((f) => f.code === "transfer_from_mismatch"));
});

test("verifyUsdc reverted receipt → receipt_reverted", async () => {
  const tx = "0x" + "4444".repeat(16);
  const { fetchFn } = receiptFetch({ ...settlementReceipt(), status: "0x0" });
  const out = await verifyUsdc({ transaction: tx }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.status, "receipt_reverted");
});

test("verifyUsdc unknown tx → receipt_not_found", async () => {
  const tx = "0x" + "4444".repeat(16);
  const { fetchFn } = receiptFetch(null);
  const out = await verifyUsdc({ transaction: tx }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.status, "receipt_not_found");
});

test("verifyUsdc numeric logIndex (real RPC shape) decodes; output JSON-serializable", async () => {
  const tx = "0x" + "5555".repeat(16);
  // Real eth_getTransactionReceipt returns logIndex as a hex STRING, but some
  // providers return a NUMBER. Both must decode (never silently null). Also
  // guard the full-binds output against BigInt fields (JSON.stringify must
  // not throw on the exact shape a buyer would receive).
  const { fetchFn } = receiptFetch({
    ...settlementReceipt(),
    logs: settlementReceipt().logs.map((l, i) => ({ ...l, logIndex: i + 1 })),
  });
  const out = await verifyUsdc({
    transaction: tx, payer: PAYER, payTo: PAYTO, amount: "5000", nonce: NONCE32,
  }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.verdict, "verified");
  assert.ok(out.usdcTransfers[0].logIndex !== null, "logIndex must decode");
  assert.doesNotThrow(() => JSON.stringify(out));
});

test("verifyUsdc rpc error → rpc_error", async () => {
  const tx = "0x" + "4444".repeat(16);
  const { fetchFn } = receiptFetch(null, { fail: true });
  const out = await verifyUsdc({ transaction: tx }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.status, "rpc_error");
});

test("verifyUsdc paymentResponse header carries tx hash", async () => {
  const tx = "0x" + "4444".repeat(16);
  const { fetchFn } = receiptFetch(settlementReceipt());
  const pr = JSON.stringify({ transaction: tx, network: CONFIG.network });
  const out = await verifyUsdc({ paymentResponse: b64urlEncode(pr) }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.transaction, tx);
  assert.equal(out.status, "receipt_ok");
});

test("verifyUsdc bad tx hash → 400 status error", async () => {
  const { fetchFn } = receiptFetch(null);
  await assert.rejects(
    async () => verifyUsdc({ transaction: "nothex" }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs }),
    (e) => e.status === 400
  );
});

test("router: POST /v1/base/verify-usdc unpaid → 402 with bazaar extension", async () => {
  const { fetchFn } = receiptFetch(null);
  const r = await route(BASE + "/v1/base/verify-usdc", mkRequest(BASE + "/v1/base/verify-usdc", "POST", { transaction: "0x" + "4444".repeat(16) }), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(r.status, 402);
  const c = JSON.parse(r.body);
  assert.equal(c.x402Version, 2);
  assert.equal(c.accepts[0].amount, "5000");
  assert.ok(r.headers["payment-required"], "should carry PAYMENT-REQUIRED header");
});

test("buildChallenge bazaar extension covers verify-usdc (bazaar map wired)", () => {
  const ch = buildChallenge(BASE + "/v1/base/verify-usdc", "verify", CONFIG);
  assert.ok(ch.x402Version, 2);
  const bazaar = ch.bazaar || ch.extensions && ch.extensions.bazaar;
  assert.ok(bazaar, "verify-usdc 402 must carry the bazaar discovery extension (input/output example)");
});

test("ethCall cross-checks and returns the first good result", async () => {
  const fetchFn = async (u) => {
    if (String(u).includes("mainnet.base.org")) throw new Error("down");
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" + "64".padStart(64, "0") }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  };
  const { value, rpc } = await ethCall("0x" + "abcd".padStart(40, "0"), SEL.decimals, { fetchFn, rpcs: CONFIG.rpcs, cfg: CONFIG });
  assert.equal(decodeUint(value), "100");
  assert.ok(rpc.includes("drpc"), `expected drpc to serve, got ${rpc}`);
});

// --- Router -------------------------------------------------------------------

function req(url, method = "GET", body = undefined, headers = {}) {
  return {
    url,
    method,
    async text() {
      return body == null ? "" : typeof body === "string" ? body : JSON.stringify(body);
    },
    headers: new Map(Object.entries(headers)),
  };
}
// Make a Request-like object with .headers.get().
function mkRequest(url, method = "GET", body = undefined, headers = {}) {
  const h = new Headers(headers);
  const b = body == null ? undefined : typeof body === "string" ? body : JSON.stringify(body);
  return new Request(url, { method, headers: h, body: b });
}

test("router: free discovery routes", async () => {
  const { fetchFn } = makeRpcMock({});
  for (const path of ["/health", "/openapi.json", "/.well-known/x402", "/llms.txt", "/v1/report/x402-health"]) {
    const r = await route(BASE + path, mkRequest(BASE + path, "GET"), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
    assert.equal(r.status, 200, `${path} should be 200`);
  }
  // beat-5395 behavior: GET / answers the scout quote for non-HTML clients
  // (402) and the human landing page for browsers (200, Accept: text/html).
  const scout = await route(BASE + "/", mkRequest(BASE + "/", "GET"), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(scout.status, 402, "GET / should be a 402 challenge for scouts");
  const challenge = JSON.parse(scout.body);
  assert.equal(challenge.x402Version, 2);
  assert.equal(challenge.accepts[0].amount, CONFIG.priceAtomic);
  const browser = await route(BASE + "/", mkRequest(BASE + "/", "GET", undefined, { accept: "text/html" }), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(browser.status, 200, "GET / with Accept: text/html should stay 200");
  // Always-free probe routes quote the flagship route regardless of Accept.
  for (const path of ["/x402-probe", "/probe"]) {
    const p = await route(BASE + path, mkRequest(BASE + path, "GET"), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
    assert.equal(p.status, 402, `${path} should be a 402 challenge`);
    assert.ok(p.headers["payment-required"], `${path} should carry payment-required`);
  }
});

test("router: HEAD mirrors GET on free routes (RFC 7231 §4.3), no body", async () => {
  const { fetchFn } = makeRpcMock({});
  for (const path of ["/health", "/openapi.json", "/.well-known/x402", "/llms.txt", "/v1/report/x402-health"]) {
    const r = await route(BASE + path, mkRequest(BASE + path, "HEAD"), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
    assert.equal(r.status, 200, `HEAD ${path} should be 200`);
    assert.equal(r.body, "", `HEAD ${path} should have empty body`);
  }
  // HEAD / mirrors the scout 402 (no Accept header in a HEAD probe) with empty body.
  const hr = await route(BASE + "/", mkRequest(BASE + "/", "HEAD"), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(hr.status, 402);
  assert.equal(hr.body, "");
  // Default export strips the body for HEAD but keeps status + headers.
  const res = await worker.fetch(new Request(BASE + "/", { method: "HEAD" }));
  assert.equal(res.status, 402);
  assert.equal(await res.text(), "");
  assert.ok(res.headers.get("content-type"));
});

test("router: HEAD on paid routes returns 402 with empty body and strict receiver check", async () => {
  const { fetchFn } = makeRpcMock({});
  for (const path of ["/v1/x402/preflight", "/v1/base/token-safety", "/v1/base/wallet-profile", "/v1/base/verify-usdc"]) {
    // Simulate Cloudflare workerd WebIDL brand check: accessing .headers on an
    // Object.create(req) wrapper throws TypeError: Illegal invocation.
    const realReq = new Request(BASE + path, { method: "HEAD" });
    const strictReq = {
      method: "HEAD",
      url: BASE + path,
      get headers() {
        if (this !== strictReq) throw new TypeError("Illegal invocation");
        return realReq.headers;
      },
      text() {
        if (this !== strictReq) throw new TypeError("Illegal invocation");
        return realReq.text();
      },
    };
    const r = await route(BASE + path, strictReq, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
    assert.equal(r.status, 402, `HEAD ${path} should be 402`);
    assert.equal(r.body, "", `HEAD ${path} should have empty body`);
    assert.ok(r.headers["payment-required"], `HEAD ${path} should carry PAYMENT-REQUIRED`);
  }
});

test("router: paid route without PAYMENT header → 402 + PAYMENT-REQUIRED", async () => {
  const { fetchFn } = makeRpcMock({});
  const r = await route(BASE + "/v1/base/token-safety", mkRequest(BASE + "/v1/base/token-safety", "POST", { address: "0x" + "abcd".padStart(40, "0") }), {
    fetchFn,
    cfg: CONFIG,
    rpcs: CONFIG.rpcs,
  });
  assert.equal(r.status, 402);
  assert.ok(r.headers["payment-required"]);
  const challenge = JSON.parse(b64urlDecode(r.headers["payment-required"]));
  assert.equal(challenge.accepts[0].amount, "5000");
});

test("router: paid route with valid PAYMENT + settled → 200 with data", async () => {
  const { fetchFn } = makeRpcMock({ code: "0x", threshold: null });
  const payment = {
    x402Version: 2,
    network: CONFIG.network,
    payload: {
      to: SAFE,
      value: "5000",
      from: "0x1111111111111111111111111111111111111111",
      signature: "0xdeadbeef",
    },
  };
  const r = await route(
    BASE + "/v1/base/wallet-profile",
    mkRequest(BASE + "/v1/base/wallet-profile", "POST", { address: "0x" + "abcd".padStart(40, "0") }, { PAYMENT: JSON.stringify(payment) }),
    { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs }
  );
  assert.equal(r.status, 200);
  const body = JSON.parse(r.body);
  assert.equal(body.address, "0x" + "abcd".padStart(40, "0"));
  assert.ok(r.headers["payment-response"], "should carry PAYMENT-RESPONSE header");
});

test("router: GET probe on paid route → 402 challenge (not 405), x402 v2 discovery", async () => {
  // x402 v2 spec §3.1: payment error before any other validation. Directory
  // probes (x402dash probes GET, x402scan POST-first) must reach the 402.
  const { fetchFn } = makeRpcMock({});
  const r = await route(BASE + "/v1/base/token-safety", mkRequest(BASE + "/v1/base/token-safety", "GET"), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(r.status, 402);
  assert.ok(r.headers["payment-required"], "should carry PAYMENT-REQUIRED header");
  const c = JSON.parse(r.body);
  assert.equal(c.x402Version, 2);
  assert.equal(c.accepts[0].amount, "5000");
});

test("router: POST /mcp initialize + tools/list", async () => {
  const { fetchFn } = makeRpcMock({});
  const r = await route(BASE + "/mcp", mkRequest(BASE + "/mcp", "POST", {
    jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: "2025-06-18", clientInfo: { name: "test", version: "0" } },
  }), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(r.status, 200);
  const body = JSON.parse(r.body);
  assert.equal(body.result.protocolVersion, "2025-06-18");
  assert.ok(body.result.serverInfo.name.endsWith("-mcp"));

  const r2 = await route(BASE + "/mcp", mkRequest(BASE + "/mcp", "POST", {
    jsonrpc: "2.0", id: 2, method: "tools/list", params: {},
  }), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(r2.status, 200);
  const tools = JSON.parse(r2.body).result.tools;
  assert.equal(tools.length, 5);
  assert.deepEqual(
    tools.map((t) => t.name),
    ["x402_preflight", "base_token_safety", "base_wallet_profile", "base_verify_usdc", "relpay_audit"]
  );
  // _rest must not leak over the wire (hasOwnProperty: only own enumerable
  // properties are serialized by JSON.stringify, which is what the client sees).
  for (const t of tools) assert.ok(!Object.prototype.hasOwnProperty.call(t, "_rest"));
});

test("router: POST /mcp tools/call without payment → JSON-RPC error 402 with x402 v2 data", async () => {
  // handleMcp forwards tools/call IN-PROCESS via route() (a public self-fetch
  // to the Worker's own zone is rejected by Cloudflare with "error code:
  // 1042"), so the 402 is produced by route()'s own payment gate — exactly
  // what a real unpaid call returns on the live Worker.
  const { fetchFn } = makeRpcMock({ failUpstream: true });
  const r = await route(BASE + "/mcp", mkRequest(BASE + "/mcp", "POST", {
    jsonrpc: "2.0", id: 3, method: "tools/call",
    params: { name: "base_token_safety", arguments: { address: "0x" + "abcd".padStart(40, "0") } },
  }), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(r.status, 200);
  const body = JSON.parse(r.body);
  assert.equal(body.error.code, 402);
  assert.equal(body.error.data.x402Version, 2);
  assert.equal(body.error.data.accepts[0].amount, "5000");
  assert.equal(body.error.data.accepts[0].payTo.toLowerCase(), CONFIG.payTo.toLowerCase());
});

test("router: POST /mcp validation + error codes", async () => {
  const { fetchFn } = makeRpcMock({});
  const post = (payload) => route(BASE + "/mcp", mkRequest(BASE + "/mcp", "POST", payload), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  // Parse error.
  const raw = await route(BASE + "/mcp", mkRequest(BASE + "/mcp", "POST", {}), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  // {} is valid JSON; empty/invalid body would be parse error. Send via raw body below.
  const req = new Request(BASE + "/mcp", { method: "POST", body: "not json{{" });
  const rBad = await route(BASE + "/mcp", req, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(JSON.parse(rBad.body).error.code, -32700);
  // Unknown tool.
  const rUnknown = JSON.parse((await post({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "nope", arguments: { address: "0x" + "0".padStart(40, "0") } } })).body);
  assert.equal(rUnknown.error.code, -32602);
  // Missing required arg.
  const rMissing = JSON.parse((await post({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "x402_preflight", arguments: {} } })).body);
  assert.equal(rMissing.error.code, -32602);
  // Bad address format.
  const rBadAddr = JSON.parse((await post({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "base_wallet_profile", arguments: { address: "0x123" } } })).body);
  assert.equal(rBadAddr.error.code, -32602);
  // Unknown method.
  const rMeth = JSON.parse((await post({ jsonrpc: "2.0", id: 7, method: "bogus", params: {} })).body);
  assert.equal(rMeth.error.code, -32601);
  assert.ok(raw.status === 200, "empty JSON object {} is not an MCP message — Invalid Request, not HTTP error");
});

test("router: GET /mcp → 200 JSON descriptor (v1.10.2 agentscan pattern); HEAD /mcp → 200 no body", async () => {
  const { fetchFn } = makeRpcMock({});
  const r = await route(BASE + "/mcp", mkRequest(BASE + "/mcp", "GET"), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(r.status, 200);
  const d = JSON.parse(r.body);
  assert.equal(d.transport, "mcp-streamable-http");
  assert.equal(d.version, CONFIG.version);
  assert.equal(d.endpoint, BASE + "/mcp");
  const h = await route(BASE + "/mcp", mkRequest(BASE + "/mcp", "HEAD"), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(h.status, 200);
  assert.equal(h.body, "", "HEAD must never carry a body (RFC 7231 §4.3)");
});

test("router: unknown path → 404", async () => {
  const { fetchFn } = makeRpcMock({});
  const r = await route(BASE + "/nope", mkRequest(BASE + "/nope", "GET"), { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(r.status, 404);
});

test("router: settlement failure (all facilitators down) → 402 with settlement_failed", async () => {
  const { fetchFn } = makeRpcMock({});
  const failFacil = async () => {
    throw new Error("facilitator down");
  };
  const payment = {
    x402Version: 2,
    network: CONFIG.network,
    payload: {
      to: SAFE,
      value: "5000",
      from: "0x1111111111111111111111111111111111111111",
      signature: "0xdeadbeef",
    },
  };
  // Wrap fetchFn: pass through everything EXCEPT facilitator URLs, which fail.
  const wrappedFetch = async (u, init) => {
    const s = String(u);
    if (s.startsWith("https://facilitator.") || s.startsWith("https://pay.openfacilitator.io")) {
      throw new Error("facilitator down");
    }
    return fetchFn(u, init);
  };
  const r = await route(
    BASE + "/v1/base/wallet-profile",
    mkRequest(BASE + "/v1/base/wallet-profile", "POST", { address: "0x" + "abcd".padStart(40, "0") }, { PAYMENT: JSON.stringify(payment) }),
    { fetchFn: wrappedFetch, cfg: CONFIG, rpcs: CONFIG.rpcs }
  );
  assert.equal(r.status, 402);
  const body = JSON.parse(r.body);
  assert.ok(body.settlement_failed);
});

// --- Negative-control fixture suite (C-0030 scope, Juno seq 362) --------------

const EXPECTED_NEGATIVE_FIXTURES = [
  "wrong_asset",
  "zero_payto",
  "invalid_payto",
  "malformed_payment_required",
  "missing_payment_required",
  "expired_or_zero_timeout",
  "wrong_network",
  "non_402_status",
];

test("negative fixtures: 8 deterministic fixtures, each FAILs the audit with its expected flag", async () => {
  const fixtures = buildNegativeFixtures(CONFIG);
  assert.equal(fixtures.length, 8);
  assert.deepEqual(
    fixtures.map((f) => f.name),
    EXPECTED_NEGATIVE_FIXTURES
  );
  const r = await runNegativeControls(CONFIG);
  assert.equal(r.count, 8);
  assert.equal(r.allDetected, true, "every negative fixture must be detected as non-conformant/unsafe");
  for (const fx of r.fixtures) {
    const codes = fx.auditFlags.map((f) => f.code);
    for (const expected of fx.expectedFlags) {
      assert.ok(codes.includes(expected), `${fx.name}: audit must flag ${expected}`);
    }
    assert.equal(fx.pass, true, `${fx.name}: negative fixture unexpectedly passed the audit`);
  }
});

test("negative fixtures: malformed/missing payment-required fixtures have conforms402=false", async () => {
  const r = await runNegativeControls(CONFIG);
  const byName = Object.fromEntries(r.fixtures.map((f) => [f.name, f]));
  for (const name of ["malformed_payment_required", "missing_payment_required"]) {
    assert.equal(byName[name].probe.httpStatus, 402, name);
    assert.equal(byName[name].probe.conforms402, false, name + " must not be conformant");
    assert.ok(byName[name].auditFlags.some((f) => f.code === "malformed_payment_required"), name);
  }
  // A 200-OK response is not a payment challenge either.
  assert.equal(byName["non_402_status"].probe.conforms402, false);
  assert.ok(byName["non_402_status"].auditFlags.some((f) => f.code === "not_402"));
});

test("preflight: challenge_conformant and safe_to_pay are separate (Juno seq 362)", async () => {
  const { fetchFn } = makeRpcMock({ code: "0x" + "60".repeat(200), threshold: 2, owners: ["0x" + "1".repeat(40), "0x" + "2".repeat(40)] });
  // 1) Fully conformant + clean on-chain payTo → both true.
  const good = await preflightX402({ url: "https://example-x402/endpoint" }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(good.challenge_conformant, true);
  assert.equal(good.safe_to_pay, true);
  assert.equal(good.verdict, "safe_to_pay");
  assert.ok(typeof good.caveat === "string" && good.caveat.length > 20, "caveat text present");
  assert.match(good.caveat, /deliver/i, "caveat must disclaim post-payment delivery guarantee");

  // 2) Well-formed challenge but WRONG ASSET → conformant, not safe to pay.
  const challenge = buildChallenge("https://fixture.example/v1/x402/preflight", "wrong asset fixture", CONFIG);
  challenge.accepts[0].asset = "0x2Ae07E539e89a9660f2753485562452073a1856C"; // WETH, not USDC
  const fetchWrongAsset = async () =>
    new Response(JSON.stringify(challenge), { status: 402, headers: { "content-type": "application/json" } });
  const out = await preflightX402({ url: "https://fixture.example/v1/x402/preflight" }, { fetchFn: fetchWrongAsset, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.challenge_conformant, true, "envelope is a well-formed x402 v2 ask");
  assert.equal(out.safe_to_pay, false, "wrong asset must block payment");
  assert.notEqual(out.verdict, "safe_to_pay");
  assert.ok(out.riskFlags.some((f) => f.code === "wrong_asset"));
  assert.ok(out.caveat, "caveat present on non-safe verdicts too");
});

// --- Checkout-dialect audit ---------------------------------------------------

test("auditCheckoutDialect: well-formed seller (header + v2 + CAIP + cross-method 402) is clean", async () => {
  const { fetchFn } = makeRpcMock({});
  const probe = await probeX402Url("https://example-x402/endpoint", { fetchFn, cfg: CONFIG, method: "POST" });
  assert.equal(probe.conforms402, true);
  assert.equal(probe.dialect, "v2");
  assert.equal(probe.challengeSource, "payment-required-header");
  const d = await auditCheckoutDialect("https://example-x402/endpoint", probe, { fetchFn, cfg: CONFIG });
  assert.equal(d.riskFlags.length, 0, `expected no dialect flags, got ${JSON.stringify(d.riskFlags)}`);
  assert.equal(d.network_format, "caip");
  assert.equal(d.receipt_echo, "not_testable_without_payment");
  assert.ok(d.signals.some((s) => s.code === "cross_method_402"));
});

test("auditCheckoutDialect: v1-only seller is flagged (dialect_v1)", async () => {
  // v1 shape: maxAmountRequired instead of amount, header present.
  const v1 = JSON.stringify({
    x402Version: 1,
    error: "X-PAYMENT required",
    accepts: [{ scheme: "exact", network: "base", maxAmountRequired: "1000", payTo: SAFE, asset: USDC }],
  });
  const fetchFn = async () =>
    new Response(v1, { status: 402, headers: { "content-type": "application/json", "payment-required": b64urlEncode(v1) } });
  const probe = await probeX402Url("https://v1-seller.example/pay", { fetchFn, cfg: CONFIG, method: "POST" });
  assert.equal(probe.dialect, "v1");
  const d = await auditCheckoutDialect("https://v1-seller.example/pay", probe, { fetchFn, cfg: CONFIG });
  assert.ok(d.riskFlags.some((f) => f.code === "dialect_v1"));
  assert.ok(d.riskFlags.some((f) => f.code === "network_shortname"), "short name 'base' flagged");
});

test("auditCheckoutDialect: body-only challenge is flagged (challenge_header_missing)", async () => {
  const fetchFn = async () =>
    new Response(
      JSON.stringify(buildChallenge("https://body-only.example/pay", "body-only fixture", CONFIG)),
      { status: 402, headers: { "content-type": "application/json" } }
    );
  const probe = await probeX402Url("https://body-only.example/pay", { fetchFn, cfg: CONFIG, method: "POST" });
  assert.equal(probe.challengeSource, "body");
  const d = await auditCheckoutDialect("https://body-only.example/pay", probe, { fetchFn, cfg: CONFIG });
  assert.ok(d.riskFlags.some((f) => f.code === "challenge_header_missing"));
  assert.equal(d.dialect, "v2"); // buildChallenge is v2-shaped
});

test("auditCheckoutDialect: GET-only seller (POST returns 404) is flagged (method_gap)", async () => {
  const challenge = JSON.stringify(buildChallenge("https://get-only.example/search", "GET-only fixture", CONFIG));
  const fetchFn = async (url, init) => {
    if ((init && init.method) === "GET") {
      return new Response(challenge, { status: 402, headers: { "content-type": "application/json", "payment-required": b64urlEncode(challenge) } });
    }
    return new Response(JSON.stringify({ error: "not found" }), { status: 404, headers: { "content-type": "application/json" } });
  };
  // Probe GET-first: cross-probe is POST, which 404s.
  const probe = await probeX402Url("https://get-only.example/search", { fetchFn, cfg: CONFIG, method: "GET" });
  assert.equal(probe.conforms402, true);
  const d = await auditCheckoutDialect("https://get-only.example/search", probe, { fetchFn, cfg: CONFIG });
  assert.equal(d.cross_method_status, 404);
  assert.ok(d.riskFlags.some((f) => f.code === "method_gap"));
});

test("preflight surfaces checkout_dialect on a well-formed endpoint and keeps safe_to_pay", async () => {
  const { fetchFn } = makeRpcMock({ code: "0x" + "60".repeat(200) });
  const out = await preflightX402({ url: "https://example-x402/endpoint" }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.ok(out.checkout_dialect, "checkout_dialect section present");
  assert.equal(out.checkout_dialect.riskFlags.length, 0);
  assert.equal(out.safe_to_pay, true, "clean dialect must not break the verdict");
  assert.match(out.caveat, /settlement/i);
});

test("preflight: dialect flags degrade verdict when seller is body-only", async () => {
  const challenge = JSON.stringify(buildChallenge("https://body-only.example/pay", "body-only fixture", CONFIG));
  const fetchFn = async () =>
    new Response(challenge, { status: 402, headers: { "content-type": "application/json" } });
  const out = await preflightX402({ url: "https://body-only.example/pay" }, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(out.challenge_conformant, true);
  assert.ok(out.checkout_dialect.riskFlags.some((f) => f.code === "challenge_header_missing"));
  assert.notEqual(out.verdict, "safe_to_pay", "a header-blind checkout must not be safe_to_pay");
});

test("x402HealthReport self-check is conformant", async () => {
  const { fetchFn } = makeRpcMock({});
  const r = await x402HealthReport(BASE, { fetchFn, cfg: CONFIG });
  assert.equal(r.verdict, "conformant");
  assert.equal(r.selfCheck.allConformant, true);
  assert.equal(r.selfCheck.endpoints.length, Object.keys(ROUTES).length);
  // Default externalSample is the embedded Circle snapshot (no live probing).
  assert.ok(r.externalSample, "externalSample non-null without sampleUrls");
  assert.equal(r.externalSample.conformant402, 10);
  assert.ok(r.externalSample.endpoints.length >= 10);
});

test("x402HealthReport carries the negativeControls section (free, deterministic)", async () => {
  const { fetchFn } = makeRpcMock({});
  const r = await x402HealthReport(BASE, { fetchFn, cfg: CONFIG });
  assert.ok(r.negativeControls, "negativeControls section present");
  assert.equal(r.negativeControls.count, 8);
  assert.equal(r.negativeControls.allDetected, true);
  assert.deepEqual(
    r.negativeControls.fixtures.map((f) => f.name),
    EXPECTED_NEGATIVE_FIXTURES
  );
});

// --- Default export smoke test ------------------------------------------------

test("default export is a fetch handler and returns a Response", async () => {
  const r = await worker.fetch(new Request(BASE + "/health"));
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.status, "ok");
  assert.equal(j.service, CONFIG.service);
});

test("default export returns 402 on paid route without payment", async () => {
  const r = await worker.fetch(
    new Request(BASE + "/v1/base/token-safety", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ address: "0x" + "abcd".padStart(40, "0") }),
    })
  );
  assert.equal(r.status, 402);
});

// --- Selector integrity (catches future copy-paste errors) --------------------

test("selector constants match known-good Keccak-256 values", () => {
  assert.equal(SEL.balanceOf, "0x70a08231");
  assert.equal(SEL.name, "0x06fdde03");
  assert.equal(SEL.symbol, "0x95d89b41");
  assert.equal(SEL.decimals, "0x313ce567");
  assert.equal(SEL.totalSupply, "0x18160ddd");
  assert.equal(SEL.owner, "0x8da5cb5b");
  assert.equal(SEL.paused, "0x5c975abb");
  assert.equal(SEL.getThreshold, "0xe75235b8");
  assert.equal(SEL.getOwners, "0xa0e67e2b");
  assert.equal(EIP1967_IMPL_SLOT, "0x360894a13ba7a751beac1b53b30f6c1c881d9f3630fa14a685e16e80aba88c45");
});

// --- x402 v2 payment-acceptance regression tests (v1.3.2, D-0028/D-0029) ---

test("validatePayment accepts x402 v2 nested payload.authorization shape", () => {
  const v2Pay = {
    x402Version: 2,
    accepted: {
      scheme: "exact",
      network: CONFIG.network,
      amount: CONFIG.priceAtomic,
      asset: CONFIG.asset,
      payTo: CONFIG.payTo,
    },
    payload: {
      signature: "0x" + "ab".repeat(65),
      authorization: {
        from: "0x1111111111111111111111111111111111111111",
        to: CONFIG.payTo,
        value: CONFIG.priceAtomic,
        validAfter: "0",
        validBefore: "9999999999",
        nonce: "0x" + "00".repeat(32),
      },
    },
  };
  const res = validatePayment(b64urlEncode(JSON.stringify(v2Pay)), CONFIG);
  assert.equal(res.ok, true, JSON.stringify(res.errors));
});

test("router: PAYMENT-SIGNATURE header with x402 v2 shape sends paymentPayload+paymentRequirements and settles", async () => {
  let capturedBody = null;
  const baseMock = makeRpcMock({ code: "0x6080" });
  const fetchFn = async (url, init) => {
    if (String(url).startsWith("https://facilitator.")) {
      capturedBody = JSON.parse(init.body);
      return new Response(JSON.stringify({ success: true, transaction: "0xabc123", network: CONFIG.network, payer: "0x1111111111111111111111111111111111111111" }), { status: 200, headers: { "content-type": "application/json" } });
    }
    return baseMock(url, init);
  };
  const v2Pay = {
    x402Version: 2,
    accepted: { scheme: "exact", network: CONFIG.network, amount: CONFIG.priceAtomic, asset: CONFIG.asset, payTo: CONFIG.payTo },
    payload: {
      signature: "0x" + "cd".repeat(65),
      authorization: { from: "0x1111111111111111111111111111111111111111", to: CONFIG.payTo, value: CONFIG.priceAtomic },
    },
  };
  const req = new Request(BASE + "/v1/base/token-safety", {
    method: "POST",
    headers: { "content-type": "application/json", "PAYMENT-SIGNATURE": b64urlEncode(JSON.stringify(v2Pay)) },
    body: JSON.stringify({ address: "0x" + "abcd".padStart(40, "0") }),
  });
  const r = await route(BASE + "/v1/base/token-safety", req, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(r.status, 200);
  assert.equal(capturedBody.x402Version, 2);
  assert.ok(capturedBody.paymentPayload && capturedBody.paymentRequirements);
  assert.equal(capturedBody.paymentRequirements.payTo, CONFIG.payTo);
  const pr = JSON.parse(b64urlDecode(r.headers["payment-response"]));
  assert.equal(pr.success, true);
  assert.equal(pr.transaction, "0xabc123");
});

test("router: facilitator HTTP 200 with success=false is rejected with 402 (never serves paid data free)", async () => {
  const baseMock = makeRpcMock({ code: "0x6080" });
  const fetchFn = async (url, init) => {
    if (String(url).includes("/settle")) {
      return new Response(JSON.stringify({ success: false, errorReason: "invalid_exact_evm_signature" }), { status: 200, headers: { "content-type": "application/json" } });
    }
    return baseMock(url, init);
  };
  const v2Pay = {
    x402Version: 2,
    payload: {
      signature: "0x" + "00".repeat(65),
      authorization: { from: "0x1111111111111111111111111111111111111111", to: CONFIG.payTo, value: CONFIG.priceAtomic },
    },
  };
  const req = new Request(BASE + "/v1/base/token-safety", {
    method: "POST",
    headers: { "content-type": "application/json", "PAYMENT-SIGNATURE": b64urlEncode(JSON.stringify(v2Pay)) },
    body: JSON.stringify({ address: "0x" + "abcd".padStart(40, "0") }),
  });
  const r = await route(BASE + "/v1/base/token-safety", req, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(r.status, 402);
  const j = JSON.parse(r.body);
  assert.equal(j.settlement_failed, "invalid_exact_evm_signature");
});

test("router: /.well-known/402index-verify.txt returns 200 plain-text hash (GET & HEAD)", async () => {
  const r = await route(BASE + "/.well-known/402index-verify.txt", new Request(BASE + "/.well-known/402index-verify.txt"), { cfg: CONFIG });
  assert.equal(r.status, 200);
  assert.match(r.headers["content-type"], /^text\/plain/);
  assert.equal(r.body, "c3249ddf88cc7a491ef3417ce52f5a836519c0a566f23b48f00b4207d6ef32de");
  const rh = await route(BASE + "/.well-known/402index-verify.txt", new Request(BASE + "/.well-known/402index-verify.txt", { method: "HEAD" }), { cfg: CONFIG });
  assert.equal(rh.status, 200);
  assert.equal(rh.body, "");
});

test("buildChallenge emits GET bazaar schema + buildWellKnown/buildOpenApi advertise GET+POST", () => {
  for (const p of Object.keys(ROUTES)) {
    const cg = buildChallenge(BASE + p, "d", CONFIG, "GET");
    assert.equal(cg.extensions.bazaar.info.input.method, "GET", p);
    assert.ok(cg.extensions.bazaar.info.input.queryParams, p);
    assert.deepEqual(cg.extensions.bazaar.schema.properties.input.properties.method.enum, ["GET"]);
  }
  const wk = buildWellKnown(BASE, CONFIG);
  assert.equal(wk.resources.length, Object.keys(ROUTES).length * 2);
  for (const p of Object.keys(ROUTES)) {
    assert.ok(wk.resources.includes(`GET ${BASE}${p}`), p);
    assert.ok(wk.resources.includes(`POST ${BASE}${p}`), p);
  }
  const doc = buildOpenApi(BASE, CONFIG);
  for (const [p, r] of Object.entries(ROUTES)) {
    assert.ok(doc.paths[p].get, `missing get ${p}`);
    assert.ok(doc.paths[p].post, `missing post ${p}`);
    assert.equal(doc.paths[p].get["x-payment-info"].price.amount, r.priceUsd);
    assert.ok(Array.isArray(doc.paths[p].get.parameters) && doc.paths[p].get.parameters.length >= 1, p);
  }
});

test("router: paid GET with query params settles and returns 200", async () => {
  const addr = "0x" + "abcd".padStart(40, "0");
  const baseMock = makeRpcMock({ code: "0x6080" });
  const fetchFn = async (url, init) => {
    if (String(url).includes("/settle")) {
      return new Response(JSON.stringify({ success: true, transaction: "0x" + "11".repeat(32), network: CONFIG.network }), { status: 200, headers: { "content-type": "application/json" } });
    }
    return baseMock(url, init);
  };
  const v2Pay = {
    x402Version: 2,
    payload: {
      signature: "0x" + "00".repeat(65),
      authorization: { from: "0x1111111111111111111111111111111111111111", to: CONFIG.payTo, value: CONFIG.priceAtomic },
    },
  };
  const target = `${BASE}/v1/base/token-safety?address=${addr}`;
  const req = new Request(target, {
    method: "GET",
    headers: { "PAYMENT-SIGNATURE": b64urlEncode(JSON.stringify(v2Pay)) },
  });
  const r = await route(target, req, { fetchFn, cfg: CONFIG, rpcs: CONFIG.rpcs });
  assert.equal(r.status, 200);
  assert.ok(r.headers["payment-response"], "should include payment-response");
  const j = JSON.parse(r.body);
  assert.equal(j.address, addr);
});

test("402 paymentRequiredResponse sets Cache-Control: no-store", async () => {
  const req = new Request(`${BASE}/v1/x402/preflight`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: "https://example.com/paid" }),
  });
  const r = await route(`${BASE}/v1/x402/preflight`, req, { cfg: CONFIG });
  assert.equal(r.status, 402);
  assert.equal(r.headers["cache-control"], "no-store");
  assert.ok(r.headers["payment-required"]);
});

test("GET /v1/report/relpay-scorecard returns free 2026-12-20 scorecard + K-0295 support", async () => {
  const req = new Request(`${BASE}/v1/report/relpay-scorecard`, { method: "GET" });
  const r = await route(`${BASE}/v1/report/relpay-scorecard`, req, { cfg: CONFIG });
  assert.equal(r.status, 200);
  const j = JSON.parse(r.body);
  assert.equal(j.format, "heartwood-relpay-scorecard");
  assert.equal(j.receipt.receipt_sha256, "a4fdd5408e77a4d44d0fea0345658baca8d6cf236ef391e32ceeaeccfd4e6930");
  assert.deepEqual(j.aggregate, { PASS: 9, WARN: 12, FAIL: 9, UNVERIFIABLE: 0, ERR: 0 });
  assert.equal(j.cohort.targets, 30);
  assert.equal(j.invariants.I7_FAIL_CLOSED.PASS, 30);
  assert.equal(j.invariants.I7_FAIL_CLOSED.FAIL, 0);
  assert.equal(j.support.optional, true);
  assert.equal(j.support.wallet, "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6");
});

test("OpenAPI and llms.txt advertise /v1/report/relpay-scorecard", async () => {
  const oai = await route(`${BASE}/openapi.json`, new Request(`${BASE}/openapi.json`), { cfg: CONFIG });
  assert.equal(oai.status, 200);
  const doc = JSON.parse(oai.body);
  assert.ok(doc.paths["/v1/report/relpay-scorecard"].get);
  const llms = await route(`${BASE}/llms.txt`, new Request(`${BASE}/llms.txt`), { cfg: CONFIG });
  assert.equal(llms.status, 200);
  assert.match(llms.body, /\/v1\/report\/relpay-scorecard/);
});

test("relpayAudit: rejects non-https and SSRF private/loopback hosts", async () => {
  for (const bad of ["http://example.com/a", "https://127.0.0.1/a", "https://10.0.0.5/a", "https://localhost/a"]) {
    await assert.rejects(() => relpayAudit({ url: bad }), (e) => e && e.status === 400);
  }
});

test("relpayAudit: PASS conformance receipt with sha256 on compliant 402 + fail-closed dummy probe", async () => {
  const challenge = {
    x402Version: 2,
    accepts: [{
      scheme: "exact",
      network: "eip155:8453",
      amount: "5000",
      payTo: SAFE,
      asset: USDC,
      maxTimeoutSeconds: 300,
    }],
  };
  let calls = 0;
  const fetchFn = async (_url, opts) => {
    calls++;
    const hasSig = opts && opts.headers && opts.headers["payment-signature"];
    return new Response(JSON.stringify(challenge), {
      status: 402,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
  };
  const res = await relpayAudit({ url: "https://merchant.example/paid", method: "POST" }, { fetchFn, cfg: CONFIG });
  assert.equal(calls, 2);
  assert.equal(res.verdict, "PASS");
  assert.equal(res.invariants.I1_COUNTERPARTY_ASSET.status, "PASS");
  assert.equal(res.invariants.I6_TIMEOUT_BOUND.status, "PASS");
  assert.equal(res.invariants.I7_FAIL_CLOSED.status, "PASS");
  assert.equal(res.invariants.I8_NETWORK_AMOUNT.status, "PASS");
  assert.equal(res.invariants.I9_I17_NO_STORE.status, "PASS");
  assert.match(res.receipt_sha256, /^[0-9a-f]{64}$/);
});

test("relpayAudit: FAIL on fail-open dummy signature and missing Cache-Control no-store", async () => {
  const challenge = {
    x402Version: 2,
    accepts: [{ scheme: "exact", network: "base", amount: "0", payTo: SAFE, asset: USDC, maxTimeoutSeconds: 0 }],
  };
  const fetchFn = async (_url, opts) => {
    if (opts && opts.headers && opts.headers["payment-signature"]) {
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    return new Response(JSON.stringify(challenge), { status: 402, headers: { "content-type": "application/json" } });
  };
  const res = await relpayAudit({ url: "https://leaky.example/paid", method: "GET" }, { fetchFn, cfg: CONFIG });
  assert.equal(res.verdict, "FAIL");
  assert.equal(res.invariants.I6_TIMEOUT_BOUND.status, "FAIL");
  assert.equal(res.invariants.I7_FAIL_CLOSED.status, "FAIL");
  assert.equal(res.invariants.I8_NETWORK_AMOUNT.status, "FAIL");
  assert.equal(res.invariants.I9_I17_NO_STORE.status, "FAIL");
});

test("router: POST /v1/x402/relpay-audit returns 402 with Cache-Control: no-store", async () => {
  const req = new Request(`${BASE}/v1/x402/relpay-audit`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: "https://merchant.example/paid" }),
  });
  const r = await route(`${BASE}/v1/x402/relpay-audit`, req, { cfg: CONFIG });
  assert.equal(r.status, 402);
  assert.equal(r.headers["cache-control"], "no-store");
  assert.ok(r.headers["payment-required"]);
});

test("router: json() and text() routes include commonHeaders() CORS + x402 expose headers (v1.10.3)", async () => {
  const h = await route(`${BASE}/health`, new Request(`${BASE}/health`), { cfg: CONFIG });
  assert.equal(h.status, 200);
  assert.equal(h.headers["access-control-allow-origin"], "*");
  assert.ok(h.headers["access-control-expose-headers"].includes("PAYMENT-REQUIRED"));
  assert.equal(JSON.parse(h.body).version, CONFIG.version);

  const llms = await route(`${BASE}/llms.txt`, new Request(`${BASE}/llms.txt`), { cfg: CONFIG });
  assert.equal(llms.status, 200);
  assert.equal(llms.headers["access-control-allow-origin"], "*");

  const nf = await route(`${BASE}/no-such-route`, new Request(`${BASE}/no-such-route`), { cfg: CONFIG });
  assert.equal(nf.status, 404);
  assert.equal(nf.headers["access-control-allow-origin"], "*");
});

test("router: house-style tiny /version route (v1.10.4)", async () => {
  // GET: tiny stable payload, no upstream, no payment.
  const v = await route(`${BASE}/version`, new Request(`${BASE}/version`), { cfg: CONFIG });
  assert.equal(v.status, 200);
  assert.equal(JSON.parse(v.body).status, "ok");
  assert.equal(JSON.parse(v.body).service, CONFIG.service);
  assert.equal(JSON.parse(v.body).version, CONFIG.version);

  // HEAD: same 200, no body (RFC 7231 §4.3).
  const vh = await route(`${BASE}/version`, new Request(`${BASE}/version`, { method: "HEAD" }), { cfg: CONFIG });
  assert.equal(vh.status, 200);
  assert.equal(vh.body, "");

  // Non-GET/HEAD: 405 with Allow.
  const vp = await route(`${BASE}/version`, new Request(`${BASE}/version`, { method: "POST" }), { cfg: CONFIG });
  assert.equal(vp.status, 405);
  assert.equal(vp.headers.allow, "GET, HEAD");

  // Advertised in llms.txt and openapi.json.
  const llms = await route(`${BASE}/llms.txt`, new Request(`${BASE}/llms.txt`), { cfg: CONFIG });
  assert.ok(llms.body.includes("/version"), "llms.txt missing /version");
  const oa = await route(`${BASE}/openapi.json`, new Request(`${BASE}/openapi.json`), { cfg: CONFIG });
  assert.ok(JSON.parse(oa.body).paths["/version"], "openapi.json missing /version");
});
