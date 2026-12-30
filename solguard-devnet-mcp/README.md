# SolGuard Devnet & x402 MCP (v1.5.0)

Fail-closed Solana Devnet v0 transaction pre-flight, live SPL rent-drift auditor, and HTTP `402` (`x402`) PaySem 9-class defect auditor, SVM `feePayer` role-separation guard, Post-Quantum wire readiness checker, terms-pinning, split-payout, and spend-clearance oracle compatible with `solana-agent-kit` v2 and stdio MCP.

Built on top of `leesinho52-spec/multihopper-solana-router` for **Solana Foundation Public Goods Grant**, **Colosseum Eternal**, and **Superteam Vietnam Build Station**.

## Why it exists

1. **PaySem 9-class `x402` auditor, SVM `feePayer` role guard & Post-Quantum wire audit (`v1.5.0`):** Inspired by [arXiv:2612.36511](https://arxiv.org/abs/2612.36511) (*The Price of Autonomy*, 9 defect classes across 545 x402 repos), `cloudflare/agents#2543` (`@x402/svm` support), `coinbase/x402` `scheme_exact_svm.md`, and `solana-foundation/solana-keychain` (Feb 2027 PQ migration), `SOLGUARD_AUDIT_X402_ROLE_AND_PQ` enforces 3-way `feePayer` / `economicPayer` / `payTo` separation (`D3`), normalizes and bounds paid-resource prefixes against traversal (`D5`), scans source code across `D1..D9`, and audits `Falcon-512` (`666B`) / `ML-DSA-44` (`2,420B`) wire MTU headroom against Solana's `1232B` packet limit.
2. **Second-`402` terms-pinning, wire signature-slot check & HTTP `/clear` oracle (`v1.4.0`):** Inspired by `pq402/pq402#15` (second-`402` changed terms & overpayment), `solana-foundation/pay-kit#464` (mismatched `TypedTransaction` signature slot vectors), and `ShinjukuStaition/shinjuku-shield#2` (external spend-clearance oracle), `SOLGUARD_VERIFY_X402_CLEARANCE` pins approved terms per `requestBinding`, rejects bait-and-switch overpayment (`X402_OVERPAYMENT_REJECTED` / `X402_TERMS_DRIFT_DETECTED`), inspects Solana wire signature vectors before signing (`SOLANA_WIRE_SIG_SLOT_MISMATCH`), and exposes `createSpendClearanceOracleHandler` (`POST /clear`).
2. **Split-payout & metered-stream firewall for `x402` (`v1.3.0`):** Inspired by `solana-foundation/pay` PRs `#607` (exact split payouts in approvals/MCP permissions) and `#605` (metered streams), `SOLGUARD_VERIFY_X402_SPLIT_OR_STREAM` reconciles primary remainder and secondary split legs with exact `BigInt` arithmetic, blocks unlisted shadow split wallets even when primary `payTo` is allowlisted, and enforces monotonic chunk sequence + cumulative budget locks on metered streams.
3. **Pre-sign & HTTP `402` firewall for Solana `x402` / `MPP` agents (`v1.2.0`):** AI agents parsing `PAYMENT-REQUIRED` headers face mainnet CAIP-2 smuggling, USDC decimal spoofing, replay double-credits (`409`), broken-settle leaks (`502` rollback), and CRLF header smuggling. `SOLGUARD_VERIFY_X402_PAYMENT` and `SOLGUARD_PROBE_X402_ENDPOINT` verify endpoints fail-closed with SHA-256 receipts (`verifyX402ReceiptHash`).
4. **Live Solana 4.5.0 rent drift & zero-mock v0 pre-flight:** Legacy Solana bots hardcode `2,039,280` lamports (`0.002039 SOL`) for a 165-byte SPL Token Account. Live `https://api.devnet.solana.com` (`solana-core 4.5.0`) returns `754,475` lamports (`0.000754 SOL`), a `63.0%` (`2.70x`) over-estimate. Compiles real `VersionedTransaction` v0 messages without broadcasting.

## Quick start

```bash
npm install
npm test
npm run smoke
npm run receipt
```

## Exposed MCP tools (`solana-agent-kit` v2 compatible)

| Tool | Purpose |
|---|---|
| `SOLGUARD_AUDIT_X402_ROLE_AND_PQ` | Enforces 3-way SVM `feePayer`/`economicPayer`/`payTo` separation (`D3`), `D5` route prefix bounds, `D1..D9` PaySem scan, and Solana Post-Quantum (`Falcon-512` / `ML-DSA-44`) wire MTU readiness |
| `SOLGUARD_VERIFY_X402_CLEARANCE` | Spend-clearance oracle combining x402 mandate checks, second-402 terms pinning against price/recipient drift, overpayment caps, and Solana wire signature-slot integrity |
| `SOLGUARD_VERIFY_X402_SPLIT_OR_STREAM` | Audits multi-recipient x402 split payouts (`BigInt` atomic reconciliation + all-leg allowlist against shadow-wallet siphon) and metered stream chunks (monotonic sequence lock, rate ceiling, stream budget cap) |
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
