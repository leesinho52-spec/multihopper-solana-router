# MultiHopper Solana Autonomous Router (`solana-agent-kit` v2 Plugin + MCP Server)

Production-grade Solana multi-hop routing plugin, deterministic split optimizer, TRM compliance budget controller, and Model Context Protocol (MCP) server integrating **MultiHopper API v1** with **`solana-agent-kit` v2**.

Built for autonomous AI agents, trading desks, and treasury bots that need privacy-preserving multi-hop routing on Solana with hard deterministic guardrails (`dryRun: true` default, `<= 100 bps` slippage ceiling, `10,000 bps` multi-destination split validation, TRM SOL pre-checks, and ordered two-phase transaction signing).

## Architecture Overview

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client"] --> Plugin["MultiHopperPlugin (6 Actions)\nsolana-agent-kit v2 + MCP"]
    Plugin --> Opt["Multi-Hop Split Optimizer\nsrc/optimizer.ts\nDirect vs 2-Hop vs 3-Hop Split"]
    Plugin --> Guard["Deterministic Policy & TRM Guard\nsrc/guards.ts\nPrefix Isolation + 10k bps + TRM SOL"]
    Opt --> Guard
    Guard --> Client["MultiHopper v1 REST Client\nsrc/client.ts\nUUID Idempotency-Key"]
    Client --> Signer["Two-Phase Signer & Broadcaster\nsrc/signer.ts\nPhase 1 keeperFundingTx -> Phase 2 routeInit"]
    Signer --> Chain["Solana RPC + MultiHopper Keepers"]
```

```text
+-----------------------+     +------------------------------+     +----------------------------+
| AI Agent / MCP Client | --> | MultiHopperPlugin (6 Tools)  | --> | Multi-Hop Split Optimizer  |
| (Claude / Cursor /    |     | solana-agent-kit v2 Adapter  |     | Direct / 2-Hop / 3-Hop     |
|  Agent Runtime)       |     +------------------------------+     | Shared-Edge AMM Accounting |
+-----------------------+                    |                     +----------------------------+
                                             v                                   |
                              +------------------------------+                   |
                              | Policy & TRM Guard Controller| <-----------------+
                              | - mh_test_ vs mh_live_ lock  |
                              | - 1..64 hops, <=20 dests     |
                              | - exact 10,000 bps split     |
                              | - 0.002 SOL/wallet TRM check |
                              +------------------------------+
                                             |
                                             v
+-----------------------+     +------------------------------+     +----------------------------+
| Solana RPC & Keepers  | <-- | Two-Phase Ephemeral Signer   | <-- | MultiHopper REST v1 Client |
| - Phase 1: keeperTx   |     | - Preserves server v0 co-sig |     | - /transfers/estimate      |
| - Phase 2: routeInit, |     | - Partial-signs legacy tx    |     | - /transfers + /prepare    |
|   orchestrator,       |     | - Null-safe resume mode      |     | - /confirm-broadcast       |
|   session, dispersion |     | - dryRun: true by default    |     | - UUID Idempotency-Key     |
+-----------------------+     +------------------------------+     +----------------------------+
```

### Core Modules

- **`src/optimizer.ts`**: Deterministic Direct 1-Hop vs 2-Hop Bridge vs 3-Hop Split planner across `SOL`, `USDC`, `JUP`, `BONK`, and `mSOL`. Aggregates cumulative order flow across shared liquidity pool edges so active-tick depth is never double-counted, and solves exact `10,000 bps` split weights via coarse-to-fine simplex search.
- **`src/guards.ts`**: Blocks mainnet (`https://multihopper.com`) unless `MULTIHOPPER_ALLOW_MAINNET=true`, enforces strict `mh_test_` vs `mh_live_` key isolation, bounds `hops` (`1..64`), `destinations` (`1..20`, exact `10,000 bps` sum), `slippageBps <= 100`, `percentFeeBps <= 75`, transfer size cap (`$10,000` default), TRM compliance SOL budget (`0.002 SOL` per screened wallet plus `> 6h` destination re-screen buffer), and constant-time HMAC-SHA256 webhook verification (`crypto.timingSafeEqual`).
- **`src/client.ts`**: Typed MultiHopper v1 REST client (`/transfers/estimate`, `/transfers`, `/transfers/:id/prepare`, `/transfers/:id/confirm-broadcast`, `/hop-library`, `/route-templates`, `/usage`) with automatic UUID `Idempotency-Key` headers on every mutating request and structured `MultiHopperApiError` handling.
- **`src/signer.ts`**: Preserves server-attached ephemeral partial signatures on `VersionedTransaction` (v0), partial-signs legacy `orchestratorInitTx`, checks wallet SOL balance before transfer creation, enforces mandatory two-phase confirmation (`keeperFundingTx` broadcast and confirmed first, followed by `routeInitTxs -> orchestratorInitTx -> sessionInitTxs -> dispersionInitTxs`), supports null-safe resume for interrupted routes, and defaults to `dryRun: true`.
- **`src/plugin.ts`**: Exports `MultiHopperPlugin` (6 `solana-agent-kit` v2 actions) and `createMultiHopperMcpServer` registering all 6 tools with Zod validation and safe `isError` handling.
- **`demo/index.html`**: Self-contained zero-CDN interactive Web Route Simulator visualizing multi-hop SVG topology, split allocation bars, strategy comparisons, TRM SOL budget ledger, live MCP JSON-RPC call previews, and simulated two-phase broadcast traces.

## Real Measured Benchmark (100 Deterministic Scenarios)

Reproduced locally via `npm run bench` (`scripts/benchmark.ts`, fixed seed `20261208`, Node.js + `tsx`). Every run evaluates all `20` directed pairs across `SOL`, `USDC`, `JUP`, `BONK`, and `mSOL` at `5` order sizes (`$500`, `$1,500`, `$3,500`, `$6,000`, `$9,000`) totaling `$410,000` simulated routed volume, running full route planning, `validateTransferPolicy()`, and mainnet `computeTrmAndSolBudget()` on every scenario.

### Strategy Comparison (100 Scenarios, Seed `20261208`)

| Strategy | Mean Slippage | P95 Slippage | `<= 100 bps` Guard Pass | Improvement vs Direct |
| --- | ---: | ---: | ---: | ---: |
| Direct 1-Hop | `114.09 bps` | `443.23 bps` | `70 / 100` | baseline |
| 2-Hop Bridge | `78.26 bps` | `193.82 bps` | `73 / 100` | `-31.4%` (`-35.83 bps`) |
| **3-Hop Split (Optimal)** | **`38.95 bps`** | **`89.50 bps`** | **`97 / 100`** | **`-65.9%` (`-75.15 bps`)** |

### Liquidity Tier Breakdown & Execution Savings

| Liquidity Tier | Scenarios | Direct Mean | 2-Hop Mean | 3-Hop Split Mean | Slippage Saved | Cumulative USD Saved |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Deep Majors (`SOL/USDC`, `SOL/mSOL`) | 20 | `18.13 bps` | `97.67 bps` | `16.62 bps` | `-8.3%` | `$22.86` |
| Mid-Cap Bridges | 50 | `63.22 bps` | `67.55 bps` | `36.26 bps` | `-42.6%` | `$875.10` |
| Long-Tail Cross (`BONK/mSOL`, `BONK/JUP`, `JUP/mSOL`) | 30 | `262.85 bps` | `83.18 bps` | `58.31 bps` | `-77.8%` | `$3,881.18` |
| **All Pairs Combined** | **100** | **`114.09 bps`** | **`78.26 bps`** | **`38.95 bps`** | **`-65.9%`** | **`$4,779.14`** |

### Latency & Safety Invariants (Measured)

- **Planning + Guard + TRM Latency:** `1.286 ms` mean | `1.217 ms` p50 | `1.674 ms` p95 | `3.392 ms` p99 (`130.30 ms` total for all 100 scenarios, `767.5 scenarios/sec`).
- **vs 2-Hop Bridge Improvement:** `-39.32 bps` average reduction (`-50.2%` relative reduction).
- **Guard Rescues:** `27` scenarios that violated the `100 bps` slippage cap under Direct 1-Hop were rescued into safe execution under 3-Hop Split (`70/100 -> 97/100`), while the remaining `3` extreme `$9,000` thin-pair orders are properly flagged by the deterministic guard.
- **Policy Invariants:** `100/100` scenarios passed exact `10,000 bps` split verification and `validateTransferPolicy()`, with an average mainnet TRM SOL budget of `0.012172 SOL`.

## Interactive Web Route Simulator

Try the hosted zero-CDN simulator at [https://leesinho52-spec.github.io/lee-sinho-demos/multihopper-demo/](https://leesinho52-spec.github.io/lee-sinho-demos/multihopper-demo/), or open `demo/index.html` directly in any browser (zero build step, zero external CDN requests):

- Switch any pair among `SOL`, `USDC`, `JUP`, `BONK`, and `mSOL` and drag order size from `$100` to `$10,000`.
- Inspect the live SVG multi-hop topology graph, per-leg DEX venues, and `10,000 bps` split allocation bar.
- Toggle `Devnet` vs `Mainnet` and `0.5h` vs `8h` duration to see live `0.002 SOL/wallet` TRM screening and `> 6h` double-screen budget updates.
- Copy ready-to-send JSON-RPC MCP payloads for `MULTIHOPPER_PLAN_OPTIMAL_ROUTE`, `MULTIHOPPER_ESTIMATE_ROUTE`, and `MULTIHOPPER_EXECUTE_ROUTE`.
- Click **Simulate 2-Phase Broadcast** to step through `[guard] -> [estimate] -> [phase-1] keeperFundingTx -> [phase-2] routeInit -> [status] completed`.

## Usage Examples

### 1. `solana-agent-kit` v2 Plugin Integration

```ts
import { Connection, Keypair } from "@solana/web3.js";
import {
  MultiHopperPlugin,
  createKeypairWallet,
  type SolanaAgentKitLike,
} from "multihopper-solana-agent-router";

const devnetKey = process.env.MULTIHOPPER_API_KEY ?? "mh_test_your_devnet_key_example";

const agent: SolanaAgentKitLike = {
  connection: new Connection("https://api.devnet.solana.com", "confirmed"),
  wallet: createKeypairWallet(Keypair.generate()),
  config: {
    MULTIHOPPER_API_KEY: devnetKey,
    MULTIHOPPER_NETWORK: "devnet",
  },
};

// 1. Plan an optimal 3-hop split before execution
const plan = await (
  MultiHopperPlugin.methods.planOptimalMultiHopperRoute as (
    a: SolanaAgentKitLike,
    i: Record<string, unknown>,
  ) => Promise<Record<string, unknown>>
)(agent, {
  inputToken: "BONK",
  outputToken: "mSOL",
  amountUsd: 3500,
  maxSlippageBps: 100,
});

// 2. Run deterministic preflight (dryRun: true by default)
const dryRun = await (
  MultiHopperPlugin.methods.executeMultiHopperRoute as (
    a: SolanaAgentKitLike,
    i: Record<string, unknown>,
  ) => Promise<Record<string, unknown>>
)(agent, {
  tokenMint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  amountRaw: "150000000",
  amountTokens: "150.0",
  tokenDecimals: 6,
  tokenSymbol: "USDC",
  recipientWallet: "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU",
  hops: 3,
  slippageBps: 50,
  dryRun: true,
});

console.log({ plan, dryRun });
```

### 2. MCP Server Wiring (`@modelcontextprotocol/sdk`)

```ts
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createMultiHopperMcpServer } from "multihopper-solana-agent-router";

// Exposes all 6 tools:
// - MULTIHOPPER_PLAN_OPTIMAL_ROUTE
// - MULTIHOPPER_ESTIMATE_ROUTE
// - MULTIHOPPER_GET_HOP_LIBRARY
// - MULTIHOPPER_EXECUTE_ROUTE
// - MULTIHOPPER_GET_STATUS
// - MULTIHOPPER_VERIFY_WEBHOOK
const mcpServer = createMultiHopperMcpServer(agent);
const transport = new StdioServerTransport();
await mcpServer.connect(transport);
```

Example MCP tool invocation payload (`tools/call`):

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "MULTIHOPPER_PLAN_OPTIMAL_ROUTE",
    "arguments": {
      "inputToken": "BONK",
      "outputToken": "mSOL",
      "amountUsd": 3500,
      "maxSlippageBps": 100
    }
  }
}
```

## Quickstart & Verification

```bash
npm install
npx tsc --noEmit
npm run build
npm test
npm run demo
npm run bench
```

Verified locally:
- `npx tsc --noEmit`: exit `0`
- `npm run build`: exit `0`
- `npm test`: `28/28` unit and integration tests passed across `6` suites (`0` failures)
- `npm run demo`: exit `0` (route optimization sample + dry-run + simulated two-phase broadcast)
- `npm run bench`: exit `0` (`100/100` scenarios verified)

## Production Onboarding & Security Notes

- Mainnet routing is blocked by default. Live execution requires both `MULTIHOPPER_ALLOW_MAINNET=true` and an `mh_live_` production integration key.
- Superteam Earn Build & Route Challenge prize qualification requires `>= $100,000` verified mainnet production volume through a registered `mh_live_` integration ID (devnet volume does not qualify).
- No private keys, seed phrases, or live API credentials are stored in this repository.

## License

Released under the [MIT License](./LICENSE) (`Copyright (c) 2026 Lee Sinho`).
