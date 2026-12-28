# SolGuard Devnet & x402 MCP

Fail-closed Solana Devnet v0 transaction pre-flight, live SPL rent-drift auditor, and HTTP `402` (`x402`) agent payment firewall compatible with `solana-agent-kit` v2 and stdio MCP.

Built on top of `leesinho52-spec/multihopper-solana-router` for **Colosseum Eternal** (Sprint #1) and **Superteam Vietnam Build Station: Winter Challenge**.

## Why it exists

1. **Pre-sign firewall for Solana `x402` / `MPP` agent payments:** AI agents parsing `PAYMENT-REQUIRED` headers face mainnet CAIP-2 smuggling, USDC decimal spoofing, prompt injection in invoice metadata, expired quotes, and unbounded session spend. `SOLGUARD_VERIFY_X402_PAYMENT` blocks unsafe invoices fail-closed and issues deterministic SHA-256 audit receipts (`verifyX402ReceiptHash`).
2. **Live Solana 4.5.0 rent drift:** Legacy Solana bots hardcode `2,039,280` lamports (`0.002039 SOL`) for a 165-byte SPL Token Account. Live `https://api.devnet.solana.com` (`solana-core 4.5.0`, slot `536,797,747`) returns `754,475` lamports (`0.000754 SOL`), a `63.0%` (`2.70x`) over-estimate.
3. **Zero-mock Devnet v0 pre-flight over MCP:** Compiles real `VersionedTransaction` v0 messages (`ComputeBudgetProgram` + `SystemProgram`) and verifies live `getSlot`, `getLatestBlockhash`, `getMinimumBalanceForRentExemption`, and `getFeeForMessage` via stdio JSON-RPC without broadcasting.

## Quick start

```bash
npm install
npm test
npm run receipt
```

## Exposed MCP tools (`solana-agent-kit` v2 compatible)

| Tool | Purpose |
|---|---|
| `SOLGUARD_PROBE_X402_ENDPOINT` | Probes a live HTTP `402` resource endpoint (`R0-R4`: `402` challenge, `Cache-Control: no-store`, `PAYMENT-REQUIRED` schema, out-of-band mainnet safety, malformed header rejection) |
| `SOLGUARD_VERIFY_X402_PAYMENT` | Parses `PAYMENT-REQUIRED` x402 v2 headers/JSON, enforces out-of-band mainnet lock, 6-decimal USDC check, spend caps, allowlist, expiry & prompt-injection guard, and emits a tamper-evident SHA-256 receipt |
| `SOLGUARD_DEVNET_PREFLIGHT` | Compiles a real Solana v0 tx and queries live Devnet RPC slot, blockhash, fee, and rent without broadcasting |
| `SOLGUARD_VALIDATE_MANDATE` | Enforces fail-closed swap/transfer mandates (out-of-band mainnet lock, slippage ceiling, circular check, blockhash freshness) |
| `SOLGUARD_AUDIT_RENT_DRIFT` | Compares live RPC rent exemption lamports against legacy `2,039,280`-lamport hardcoded constants |
| `SOLGUARD_COMPARE_ROUTE_SAFETY` | Compares Direct 1-Hop vs 3-Hop Split constant-product AMM slippage against live Solana v0 transaction cost |

## Security invariants

- `allowMainnet` is excluded from every MCP JSON `inputSchema` and Zod schema; any attempt to pass `allowMainnet` inside tool arguments triggers `UNAUTHORIZED_MAINNET_OVERRIDE_ATTEMPT`.
- Mainnet execution requires explicit server-side out-of-band configuration (`agentContext.policyOverrides.allowMainnet = true` or `SOLGUARD_ALLOW_MAINNET=true`).
- Every x402 gate evaluation returns a canonical SHA-256 `receiptHash`; modifying any output field invalidates `verifyX402ReceiptHash(receipt)`.
- `createX402HttpMiddleware` enforces HTTP header CRLF sanitization, `InMemoryReplayStore` anti-double-credit (`409 Conflict`), and broken-settle rollback (`502 SETTLEMENT_FAILED`, never burning the nonce before fulfillment succeeds).
- Official MCP Registry metadata is shipped in `server.json`.

## License

MIT
