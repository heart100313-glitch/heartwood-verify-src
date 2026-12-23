# heartwood-verify

Deterministic Base Mainnet **x402 v2 pre-flight & contract-safety API** for AI agents:
pre-check any x402 endpoint before paying, verify ERC-20 token safety, profile
counterparty wallets, and verify USDC settlement receipts.

Live: `https://heartwood-verify.g7rgjskkw6.workers.dev/` — free discovery routes,
paid routes at **$0.005 USDC per call** via x402 v2 on Base (`eip155:8453`).

## Free discovery & status routes

| Route | Purpose |
|---|---|
| `GET /health` | Status + version + payTo/asset contract |
| `GET /version` | Tiny stable version route (house style; drift-guard friendly) |
| `GET /openapi.json` | OpenAPI schema |
| `GET /llms.txt` | LLM-friendly route summary |
| `GET /.well-known/x402` | x402 v2 payment manifest (prices, facilitators) |
| `GET /.well-known/agent.json` | agent.json v1.3 capability manifest |
| `GET /.well-known/agent-card.json` | A2A agent card |
| `GET /.well-known/ard.json` | Agentic Resource Discovery manifest |
| `GET /.well-known/mcp/server-card.json` | MCP server card |
| `GET /v1/report/x402-health` | Free self-check of own paid-route 402 envelopes + discovery routes |
| `GET /v1/x402/earnings-diagnostic?url=` | Probe one external endpoint (free) |
| `GET /v1/report/relpay-scorecard` | Free relpay conformance scorecard |

## Paid routes (`POST`, $0.005 USDC via x402 v2)

| Route | What it does |
|---|---|
| `/v1/x402/preflight` | Pre-payment safety check on any x402 URL: 402 envelope conformance, checkout-dialect audit, on-chain payTo verification, `safe_to_pay` verdict with risk flags |
| `/v1/base/token-safety` | Base ERC-20 / contract pre-flight: bytecode, metadata, EIP-1967 proxy slots, pause checks, Sourcify status |
| `/v1/base/wallet-profile` | Counterparty readiness: balances, nonce, EOA vs Safe vs contract classification |
| `/v1/base/verify-usdc` | Post-payment settlement receipt verifier: on-chain Transfer logs, EIP-3009 AuthorizationUsed binding |
| `/v1/x402/relpay-audit` | RelPay fail-closed conformance audit with SHA-256 receipt |

`POST /mcp` mirrors the paid routes as a stateless streamable-HTTP MCP server
(JSON-RPC; first `tools/call` returns a 402 PaymentRequired payload).

## Payment

x402 v2, Base Mainnet USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`).
Paid routes answer `402` with a v2 PaymentRequired manifest when called without
payment; retry with `Payment-Signature`/`PAYMENT-RESPONSE` per x402 v2.
See `/.well-known/x402` for the live manifest.

## Local tests

Offline unit tests (no network, no payment):

```bash
node worker_test.mjs   # or: make -C worker/heartwood-verify test
```

## Support

This tool is completely free. Electricity and hosting are paid out of pocket.
If it saves you time, optional support is welcome — USDC on Base mainnet to the
Base Safe `0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6`. Funding is never
required to use any route, free or paid.