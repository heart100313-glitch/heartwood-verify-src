/**
 * MCP (streamable HTTP, stateless) surface for heartwood-verify.
 *
 * Exposes the four paid REST routes as MCP tools so MCP clients (Bazaar MCP
 * servers, @x402/mcp clients, any JSON-RPC MCP transport) can discover and
 * call them. Payments are x402 v2 EIP-3009 (USDC on Base Mainnet):
 *   - The FIRST `tools/call` for a tool returns JSON-RPC error code 402
 *     with `data` = the standard x402 v2 PaymentRequired object (spec:
 *     x402-foundation/x402 MCP integration, `MCP_PAYMENT_REQUIRED_CODE`).
 *   - The client retries with a base64url x402 v2 payment object in
 *     `params._meta["x402/payment"]`. We forward it as a `PAYMENT` header to
 *     the matching REST route, which validates + settles via the configured
 *     public facilitators and serves the data only after settlement.
 *
 * Stateless per request: no session, no server→client channel, so GET /mcp
 * is answered 405 (JSON-RPC error body) instead of an SSE stream.
 *
 * Zero dependencies; imports from ./index.js only.
 */
import {
  ROUTES,
  CONFIG,
  b64urlDecode,
  buildChallenge,
} from "./index.js";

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
      if (typeof args.transaction === "string") {
        if (!/^0x[0-9a-fA-F]{64}$/.test(args.transaction)) {
          return rpcError(id, -32602, "Invalid params: transaction must be a 0x + 64-hex tx hash");
        }
        args.transaction = args.transaction.trim();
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
      // Forward to our own paid route IN-PROCESS (see index.js inline note):
      // a public self-fetch to the Worker's own zone is rejected by
      // Cloudflare with "error code: 1042", so route() is called directly.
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
