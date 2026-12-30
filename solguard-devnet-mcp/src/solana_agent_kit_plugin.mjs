import { z } from "zod";
import { runLiveDevnetPreflight } from "./devnet_preflight.mjs";
import { auditRentDrift, evaluateAgentMandate } from "./mandate_guard.mjs";
import { verifyX402PaymentIntent } from "./x402_mandate_gate.mjs";
import { probeX402HttpEndpoint } from "./x402_http_guard.mjs";
import {
  InMemoryStreamBudgetStore,
  verifyX402MeteredStream,
  verifyX402SplitPayouts,
} from "./x402_split_stream_guard.mjs";
import {
  InMemoryTermsPinStore,
  verifyX402Clearance,
} from "./x402_terms_pin_wire_guard.mjs";
import { runFullRoleAndPqAudit } from "./x402_role_pq_auditor.mjs";

const DEFAULT_PLUGIN_STREAM_STORE = new InMemoryStreamBudgetStore();
const DEFAULT_PLUGIN_TERMS_STORE = new InMemoryTermsPinStore();

const devnetPreflightSchema = z.object({
  computeUnits: z.number().int().min(10_000).max(400_000).default(200_000),
  priorityFeeMicroLamports: z.number().int().min(0).max(500_000).default(100_000),
  amountUsd: z.number().positive().max(10_000).default(500),
  slippageBps: z.number().int().min(0).max(100).default(52),
  solPriceUsd: z.number().positive().default(58.82),
});

// SECURITY: allowMainnet is NEVER exposed as an LLM/MCP tool parameter.
// Mainnet authorization can only be supplied out-of-band via agentContext.policyOverrides or process.env.SOLGUARD_ALLOW_MAINNET.
const validateMandateSchema = z.object({
  network: z.enum(["devnet", "mainnet", "testnet"]).default("devnet"),
  payer: z.string().min(1),
  recipient: z.string().min(1),
  tokenMint: z.string().optional(),
  amountUsd: z.number(),
  slippageBps: z.number().int().default(50),
  computeUnits: z.number().int().default(200_000),
  priorityFeeMicroLamports: z.number().int().default(100_000),
  blockhashAgeSlots: z.number().optional(),
  memo: z.string().optional(),
  intentNote: z.string().optional(),
});

const auditRentDriftSchema = z.object({
  liveRentLamports: z.number().int().positive(),
  dataBytes: z.number().int().min(0).default(165),
  solPriceUsd: z.number().positive().default(58.82),
});

const compareRouteSafetySchema = z.object({
  pair: z.enum(["BONK/mSOL", "SOL/USDC", "JUP/USDC"]),
  amountUsd: z.number().positive().max(10_000),
  maxSlippageBps: z.number().int().min(1).max(100).default(100),
  liveFeeLamports: z.number().int().positive().default(25_000),
  solPriceUsd: z.number().positive().default(58.82),
});

// SECURITY: allowMainnet is NEVER exposed in verifyX402PaymentSchema.
const verifyX402PaymentSchema = z.object({
  paymentRequiredHeader: z.string().optional(),
  scheme: z.string().default("exact"),
  network: z.string().default("solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"),
  payer: z.string().optional(),
  payTo: z.string().optional(),
  asset: z.string().optional(),
  amount: z.union([z.string(), z.number()]).optional(),
  assetDecimals: z.number().int().min(0).max(18).default(6),
  unitPriceUsd: z.number().positive().default(1),
  resource: z.string().optional(),
  description: z.string().optional(),
  memo: z.string().optional(),
  validBeforeEpochSec: z.number().optional(),
  maxTimeoutSeconds: z.number().int().optional(),
  priorSessionSpendUsd: z.number().min(0).default(0),
});

// SECURITY: allowMainnet is NEVER exposed in probeX402EndpointSchema.
const probeX402EndpointSchema = z.object({
  url: z.string().url(),
  timeoutMs: z.number().int().min(500).max(15_000).default(8_000),
  runMalformedProbe: z.boolean().default(true),
});

// SECURITY: allowMainnet is NEVER exposed in verifyX402SplitOrStreamSchema.
const verifyX402SplitOrStreamSchema = z.object({
  mode: z.enum(["split", "stream"]).default("split"),
  network: z.string().default("solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"),
  payer: z.string().optional(),
  payTo: z.string().optional(),
  asset: z.string().optional(),
  amount: z.union([z.string(), z.number()]).optional(),
  assetDecimals: z.number().int().min(0).max(18).default(6),
  unitPriceUsd: z.number().positive().default(1),
  resource: z.string().optional(),
  description: z.string().optional(),
  memo: z.string().optional(),
  splits: z.array(z.object({
    payTo: z.string().optional(),
    recipient: z.string().optional(),
    amount: z.union([z.string(), z.number()]).optional(),
    amountAtomic: z.union([z.string(), z.number()]).optional(),
    label: z.string().optional(),
    memo: z.string().optional(),
  })).optional(),
  streamId: z.string().optional(),
  chunkIndex: z.number().int().optional(),
  lastChunkIndex: z.number().int().optional(),
  chunkDurationSec: z.number().int().optional(),
  priorStreamSpendUsd: z.number().min(0).optional(),
  streamExpiresAtEpochSec: z.number().optional(),
  priorSessionSpendUsd: z.number().min(0).default(0),
});

// SECURITY: allowMainnet is NEVER exposed in verifyX402ClearanceSchema.
const verifyX402ClearanceSchema = z.object({
  paymentRequiredHeader: z.string().optional(),
  scheme: z.string().default("exact"),
  network: z.string().default("solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"),
  payer: z.string().optional(),
  payTo: z.string().optional(),
  asset: z.string().optional(),
  amount: z.union([z.string(), z.number()]).optional(),
  quotedAmountAtomic: z.union([z.string(), z.number()]).optional(),
  assetDecimals: z.number().int().min(0).max(18).default(6),
  unitPriceUsd: z.number().positive().default(1),
  requestBinding: z.string().optional(),
  resource: z.string().optional(),
  description: z.string().optional(),
  memo: z.string().optional(),
  wireTxBase64: z.string().optional(),
  requireSignedWireSignatures: z.boolean().default(false),
  validBeforeEpochSec: z.number().optional(),
  maxTimeoutSeconds: z.number().int().optional(),
  priorSessionSpendUsd: z.number().min(0).default(0),
});

// SECURITY: allowMainnet is NEVER exposed in auditX402RoleAndPqSchema.
const auditX402RoleAndPqSchema = z.object({
  network: z.string().default("solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"),
  feePayer: z.string().optional(),
  economicPayer: z.string().optional(),
  payTo: z.string().optional(),
  transferDestination: z.string().optional(),
  claimedPayer: z.string().optional(),
  requiredAmountAtomic: z.union([z.string(), z.number()]).optional(),
  settledAmountAtomic: z.union([z.string(), z.number()]).optional(),
  requestPath: z.string().optional(),
  protectedPrefix: z.string().optional(),
  sourceSnippet: z.string().optional(),
  pqScheme: z.enum(["ed25519", "falcon-512", "ml-dsa-44", "slh-dsa-128s"]).optional(),
  baseMessageBytes: z.number().int().positive().optional(),
  signatureCount: z.number().int().positive().optional(),
  hasRecoveryRegistryKey: z.boolean().optional(),
  allowExtendedSimdMtu: z.boolean().optional(),
});

/**
 * Constant-product AMM reserve depth model (x * y = k):
 * priceImpactBps(dx, R) = (dx / (R + dx)) * 10_000.
 * Reserves calibrated to reproduce multihopper-solana-router's exact $3,500 BONK/mSOL
 * benchmark (273.17 bps direct -> 51.69 bps 3-hop split across 11% / 63% / 26% legs)
 * while maintaining true nonlinear constant-product curvature at every trade size.
 */
const PAIR_RESERVE_MODELS = {
  "BONK/mSOL": {
    directReserveUsd: 124_625.25,
    legs: [
      { label: "11% BONK->SOL->mSOL", share: 0.11, effectiveReserveUsd: 74_098 },
      { label: "63% BONK->USDC->mSOL", share: 0.63, effectiveReserveUsd: 424_377 },
      { label: "26% BONK->JUP->mSOL", share: 0.26, effectiveReserveUsd: 175_140 },
    ],
  },
  "SOL/USDC": {
    directReserveUsd: 827_844.0,
    legs: [
      { label: "45% SOL->USDC direct", share: 0.45, effectiveReserveUsd: 853_500 },
      { label: "35% SOL->mSOL->USDC", share: 0.35, effectiveReserveUsd: 663_833 },
      { label: "20% SOL->JUP->USDC", share: 0.20, effectiveReserveUsd: 379_333 },
    ],
  },
  "JUP/USDC": {
    directReserveUsd: 291_859.0,
    legs: [
      { label: "30% JUP->USDC direct", share: 0.30, effectiveReserveUsd: 289_000 },
      { label: "50% JUP->SOL->USDC", share: 0.50, effectiveReserveUsd: 481_667 },
      { label: "20% JUP->mSOL->USDC", share: 0.20, effectiveReserveUsd: 192_667 },
    ],
  },
};

function constantProductImpactBps(tradeUsd, reserveUsd) {
  return (tradeUsd / (reserveUsd + tradeUsd)) * 10_000;
}

function resolveOutOfBandPolicy(agent) {
  const fromAgent = agent && typeof agent === "object" && agent.policyOverrides ? agent.policyOverrides : {};
  const allowMainnet = fromAgent.allowMainnet === true || process.env.SOLGUARD_ALLOW_MAINNET === "true";
  return { ...fromAgent, allowMainnet };
}

export const solguardDevnetPreflightAction = {
  name: "SOLGUARD_DEVNET_PREFLIGHT",
  similes: ["preflight solana v0 transaction", "check live devnet fee and rent", "verify solana rpc pre-sign"],
  description:
    "Compile a real Solana VersionedTransaction v0 (ComputeBudget + transfer) and verify live Devnet RPC slot, blockhash, getFeeForMessage, and SPL rent exemption without broadcasting.",
  examples: [
    [
      {
        input: { computeUnits: 200000, priorityFeeMicroLamports: 100000, amountUsd: 500, slippageBps: 52, solPriceUsd: 58.82 },
        output: { status: "PREFLIGHT_VERIFIED", broadcasted: false },
        explanation: "Runs live Solana Devnet RPC pre-flight and returns fee + rent telemetry.",
      },
    ],
  ],
  schema: devnetPreflightSchema,
  handler: async (agent, rawInput) => {
    const input = devnetPreflightSchema.parse(rawInput || {});
    return await runLiveDevnetPreflight({
      ...input,
      policyOverrides: resolveOutOfBandPolicy(agent),
    });
  },
};

export const solguardValidateMandateAction = {
  name: "SOLGUARD_VALIDATE_MANDATE",
  similes: ["validate agent spending mandate", "block unsafe solana swap", "audit pre-sign policy"],
  description:
    "Enforce fail-closed pre-sign agent guardrails: out-of-band mainnet opt-in lock, slippage ceiling, amount cap, circular transfer check, blockhash freshness, and prompt-injection memo blocking.",
  examples: [
    [
      {
        input: {
          network: "mainnet",
          payer: "11111111111111111111111111111111",
          recipient: "So11111111111111111111111111111111111111112",
          amountUsd: 500,
          slippageBps: 50,
        },
        output: { decision: "BLOCK", passed: false },
        explanation: "Rejects unauthorized mainnet execution by default.",
      },
    ],
  ],
  schema: validateMandateSchema,
  handler: async (agent, rawInput) => {
    const input = validateMandateSchema.parse(rawInput);
    const outOfBandPolicy = resolveOutOfBandPolicy(agent);
    // Preserve smuggling signal if untrusted caller tried passing allowMainnet outside schema (bool/string/num)
    const smuggledMainnet =
      rawInput &&
      typeof rawInput === "object" &&
      (rawInput.allowMainnet === true ||
        String(rawInput.allowMainnet ?? "").trim().toLowerCase() === "true" ||
        rawInput.allowMainnet === 1);
    const reqPayload = smuggledMainnet ? { ...input, allowMainnet: true } : input;
    return evaluateAgentMandate(reqPayload, outOfBandPolicy);
  },
};

export const solguardAuditRentDriftAction = {
  name: "SOLGUARD_AUDIT_RENT_DRIFT",
  similes: ["audit solana rent drift", "compare live rent vs legacy 2039280 lamports"],
  description:
    "Compare live Solana RPC getMinimumBalanceForRentExemption lamports against the legacy 2,039,280-lamport SPL Token Account baseline to expose over-budgeted agent fee estimators.",
  examples: [
    [
      {
        input: { liveRentLamports: 754475, dataBytes: 165, solPriceUsd: 58.82 },
        output: { driftPct: 63.0, overquoteMultiple: 2.7, status: "RENT_DRIFT_DETECTED" },
        explanation: "Flags 63.0% rent drift on Solana 4.5.0 Devnet vs legacy hardcoded constants.",
      },
    ],
  ],
  schema: auditRentDriftSchema,
  handler: async (_agent, rawInput) => {
    const input = auditRentDriftSchema.parse(rawInput);
    return auditRentDrift(input.liveRentLamports, input.dataBytes, input.solPriceUsd);
  },
};

export const solguardCompareRouteSafetyAction = {
  name: "SOLGUARD_COMPARE_ROUTE_SAFETY",
  similes: ["compare direct vs 3-hop solana route", "check route savings vs live solana v0 fee"],
  description:
    "Compare Direct 1-Hop vs 3-Hop Split constant-product AMM slippage against the caller's maxSlippageBps guard ceiling and quantify net savings relative to live Solana v0 network transaction cost.",
  examples: [
    [
      {
        input: { pair: "BONK/mSOL", amountUsd: 3500, maxSlippageBps: 100, liveFeeLamports: 25000, solPriceUsd: 58.82 },
        output: { directDecision: "BLOCK", splitDecision: "PASS", savedUsd: 77.52 },
        explanation: "Demonstrates how 3-hop split rescues a $3,500 BONK/mSOL swap blocked on direct 1-hop.",
      },
    ],
  ],
  schema: compareRouteSafetySchema,
  handler: async (_agent, rawInput) => {
    const input = compareRouteSafetySchema.parse(rawInput);
    const model = PAIR_RESERVE_MODELS[input.pair];
    const directBps = Number(constantProductImpactBps(input.amountUsd, model.directReserveUsd).toFixed(2));
    const weightedSplitBps = model.legs.reduce((acc, leg) => {
      const legTrade = input.amountUsd * leg.share;
      return acc + leg.share * constantProductImpactBps(legTrade, leg.effectiveReserveUsd);
    }, 0);
    const splitBps = Number(weightedSplitBps.toFixed(2));
    const bpsSaved = Number((directBps - splitBps).toFixed(2));
    const savedUsd = Number(((bpsSaved / 10_000) * input.amountUsd).toFixed(2));
    const txFeeUsd = Number(((input.liveFeeLamports / 1_000_000_000) * input.solPriceUsd).toFixed(6));
    const savingsToFeeMultiple = txFeeUsd > 0 ? Number((savedUsd / txFeeUsd).toFixed(0)) : 0;

    return {
      pricingModel: "constant_product_x_times_y_eq_k",
      pair: input.pair,
      amountUsd: input.amountUsd,
      maxSlippageBps: input.maxSlippageBps,
      direct1HopBps: directBps,
      directDecision: directBps > input.maxSlippageBps ? "BLOCK" : "PASS",
      split3HopBps: splitBps,
      splitDecision: splitBps > input.maxSlippageBps ? "BLOCK" : "PASS",
      bpsSaved,
      savedUsd,
      liveV0TxFeeUsd: txFeeUsd,
      savingsToFeeMultiple,
      splitLegs: model.legs.map((l) => l.label),
    };
  },
};

export const solguardVerifyX402PaymentAction = {
  name: "SOLGUARD_VERIFY_X402_PAYMENT",
  similes: ["verify x402 solana invoice", "audit http 402 payment intent", "check x402 mandate and receipt"],
  description:
    "Parse and fail-closed verify a Solana x402/MPP HTTP 402 payment requirement (base64 header or JSON) against out-of-band mainnet lock, USDC decimal integrity, atomic spend caps, allowlist, expiry, and prompt-injection checks, returning a tamper-evident SHA-256 receipt.",
  examples: [
    [
      {
        input: {
          network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
          payer: "11111111111111111111111111111111",
          payTo: "So11111111111111111111111111111111111111112",
          asset: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
          amount: "500000",
          assetDecimals: 6,
          resource: "https://api.devnet.example/quote",
        },
        output: { decision: "PASS", amountUsd: 0.5 },
        explanation: "Verifies $0.50 Devnet USDC x402 invoice and issues SHA-256 audit receipt.",
      },
    ],
  ],
  schema: verifyX402PaymentSchema,
  handler: async (agent, rawInput) => {
    const input = verifyX402PaymentSchema.parse(rawInput || {});
    const outOfBandPolicy = resolveOutOfBandPolicy(agent);
    const smuggledMainnet =
      rawInput &&
      typeof rawInput === "object" &&
      (rawInput.allowMainnet === true ||
        String(rawInput.allowMainnet ?? "").trim().toLowerCase() === "true" ||
        rawInput.allowMainnet === 1);
    const payload = input.paymentRequiredHeader
      ? input.paymentRequiredHeader
      : smuggledMainnet
        ? { ...input, allowMainnet: true }
        : input;
    return verifyX402PaymentIntent(payload, outOfBandPolicy, {
      priorSessionSpendUsd: input.priorSessionSpendUsd,
      smuggledMainnet,
    });
  },
};

export const solguardProbeX402EndpointAction = {
  name: "SOLGUARD_PROBE_X402_ENDPOINT",
  similes: ["probe http 402 endpoint", "audit x402 resource server conformance", "check 402 cache-control and header"],
  description:
    "Send an unpaid-safe HTTP 402 conformance probe (R0-R4) against a live URL to verify 402 status, Cache-Control: no-store, PAYMENT-REQUIRED schema, out-of-band mainnet safety, and malformed header rejection.",
  examples: [
    [
      {
        input: { url: "http://127.0.0.1:4020/api/route-quote", runMalformedProbe: true },
        output: { conformancePassed: true, passedCount: 5, totalChecks: 5 },
        explanation: "Audits a live x402 resource endpoint without spending funds.",
      },
    ],
  ],
  schema: probeX402EndpointSchema,
  handler: async (agent, rawInput) => {
    const input = probeX402EndpointSchema.parse(rawInput);
    const outOfBandPolicy = resolveOutOfBandPolicy(agent);
    return await probeX402HttpEndpoint(input.url, {
      policyOverrides: outOfBandPolicy,
      timeoutMs: input.timeoutMs,
      runMalformedProbe: input.runMalformedProbe,
    });
  },
};

export const solguardVerifyX402SplitOrStreamAction = {
  name: "SOLGUARD_VERIFY_X402_SPLIT_OR_STREAM",
  similes: ["verify x402 split payouts", "audit x402 metered stream chunk", "block shadow split wallet"],
  description:
    "Fail-closed guard for x402 exact split payouts (BigInt atomic reconciliation + allowlist on all secondary split recipients) and metered streaming chunks (monotonic sequence lock, rate ceiling, cumulative stream cap), returning a SHA-256 receipt.",
  examples: [
    [
      {
        input: {
          mode: "split",
          network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
          payer: "11111111111111111111111111111111",
          payTo: "So11111111111111111111111111111111111111112",
          asset: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
          amount: "5000000",
          splits: [{ payTo: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", amount: "1000000" }],
        },
        output: { decision: "PASS", exactTotalMatch: true, primaryShareBps: 8000 },
        explanation: "Reconciles $5 USDC split payment with 80% primary remainder and allowlist check.",
      },
    ],
  ],
  schema: verifyX402SplitOrStreamSchema,
  handler: async (agent, rawInput) => {
    const input = verifyX402SplitOrStreamSchema.parse(rawInput || {});
    const outOfBandPolicy = resolveOutOfBandPolicy(agent);
    const smuggledMainnet =
      rawInput &&
      typeof rawInput === "object" &&
      (rawInput.allowMainnet === true ||
        String(rawInput.allowMainnet ?? "").trim().toLowerCase() === "true" ||
        rawInput.allowMainnet === 1 ||
        (Array.isArray(rawInput.splits) &&
          rawInput.splits.some(
            (s) =>
              s &&
              typeof s === "object" &&
              (s.allowMainnet === true || String(s.allowMainnet ?? "").trim().toLowerCase() === "true" || s.allowMainnet === 1),
          )));
    const payload = smuggledMainnet ? { ...input, allowMainnet: true } : input;
    const streamStore =
      agent && typeof agent === "object" && agent.streamStore instanceof InMemoryStreamBudgetStore
        ? agent.streamStore
        : DEFAULT_PLUGIN_STREAM_STORE;
    const ctx = {
      priorSessionSpendUsd: input.priorSessionSpendUsd,
      smuggledMainnet,
      streamStore,
    };
    if (input.mode === "stream") {
      return verifyX402MeteredStream(payload, outOfBandPolicy, ctx);
    }
    return verifyX402SplitPayouts(payload, outOfBandPolicy, ctx);
  },
};

export const solguardVerifyX402ClearanceAction = {
  name: "SOLGUARD_VERIFY_X402_CLEARANCE",
  similes: ["verify x402 terms pinning", "audit solana wire signatures", "spend clearance oracle"],
  description:
    "Pre-sign spend-clearance oracle combining x402 mandate checks, second-402 terms pinning against price/recipient drift, overpayment caps, and Solana wire signature-slot integrity, returning a SHA-256 clearance receipt.",
  examples: [
    [
      {
        input: {
          requestBinding: "POST:https://api.devnet.example/shield-pay",
          network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
          payer: "11111111111111111111111111111111",
          payTo: "So11111111111111111111111111111111111111112",
          asset: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
          amount: "500000",
        },
        output: { decision: "ALLOW", pinStatus: "PINNED_NEW" },
        explanation: "Pins initial Devnet x402 terms and verifies wire signature integrity before spend.",
      },
    ],
  ],
  schema: verifyX402ClearanceSchema,
  handler: async (agent, rawInput) => {
    const input = verifyX402ClearanceSchema.parse(rawInput || {});
    const outOfBandPolicy = resolveOutOfBandPolicy(agent);
    const smuggledMainnet =
      rawInput &&
      typeof rawInput === "object" &&
      (rawInput.allowMainnet === true ||
        String(rawInput.allowMainnet ?? "").trim().toLowerCase() === "true" ||
        rawInput.allowMainnet === 1);
    const payload = smuggledMainnet ? { ...input, allowMainnet: true } : input;
    const termsStore =
      agent && typeof agent === "object" && agent.termsStore instanceof InMemoryTermsPinStore
        ? agent.termsStore
        : DEFAULT_PLUGIN_TERMS_STORE;
    return verifyX402Clearance(payload, outOfBandPolicy, {
      priorSessionSpendUsd: input.priorSessionSpendUsd,
      smuggledMainnet,
      termsStore,
    });
  },
};

export const solguardAuditX402RoleAndPqAction = {
  name: "SOLGUARD_AUDIT_X402_ROLE_AND_PQ",
  similes: ["audit x402 feepayer role confusion", "scan paysem 9 defect classes", "check solana post-quantum wire mtu"],
  description:
    "Audit Solana x402 3-way role separation (feePayer vs economicPayer vs payTo), D5 paid-route segment boundary, PaySem 9-class static defects (arXiv:2612.36511), and Solana Post-Quantum (Falcon-512 / ML-DSA-44) wire MTU readiness.",
  examples: [
    [
      {
        input: {
          network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
          feePayer: "11111111111111111111111111111111",
          economicPayer: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
          payTo: "So11111111111111111111111111111111111111112",
          requiredAmountAtomic: "500000",
          settledAmountAtomic: "500000",
          requestPath: "/api/paid/quote",
          protectedPrefix: "/api/paid",
          pqScheme: "falcon-512",
        },
        output: { decision: "PASS", passed: true },
        explanation: "Verifies 3-way SVM role separation, strict D5 boundary, and Falcon-512 MTU headroom.",
      },
    ],
  ],
  schema: auditX402RoleAndPqSchema,
  handler: async (agent, rawInput) => {
    const input = auditX402RoleAndPqSchema.parse(rawInput || {});
    const outOfBandPolicy = resolveOutOfBandPolicy(agent);
    const smuggledMainnet =
      rawInput &&
      typeof rawInput === "object" &&
      (rawInput.allowMainnet === true ||
        String(rawInput.allowMainnet ?? "").trim().toLowerCase() === "true" ||
        rawInput.allowMainnet === 1);
    const payload = smuggledMainnet ? { ...input, allowMainnet: true } : input;
    return runFullRoleAndPqAudit(payload, outOfBandPolicy);
  },
};

/**
 * Drop-in `solana-agent-kit` v2 Plugin interface (`name`, `methods`, `actions`, `initialize`).
 */
export const SolGuardPlugin = {
  name: "solguard-devnet",
  methods: {
    solguardDevnetPreflight: (agent, input) => solguardDevnetPreflightAction.handler(agent, input),
    solguardValidateMandate: (agent, input) => solguardValidateMandateAction.handler(agent, input),
    solguardAuditRentDrift: (agent, input) => solguardAuditRentDriftAction.handler(agent, input),
    solguardCompareRouteSafety: (agent, input) => solguardCompareRouteSafetyAction.handler(agent, input),
    solguardVerifyX402Payment: (agent, input) => solguardVerifyX402PaymentAction.handler(agent, input),
    solguardProbeX402Endpoint: (agent, input) => solguardProbeX402EndpointAction.handler(agent, input),
    solguardVerifyX402SplitOrStream: (agent, input) => solguardVerifyX402SplitOrStreamAction.handler(agent, input),
    solguardVerifyX402Clearance: (agent, input) => solguardVerifyX402ClearanceAction.handler(agent, input),
    solguardAuditX402RoleAndPq: (agent, input) => solguardAuditX402RoleAndPqAction.handler(agent, input),
  },
  actions: [
    solguardDevnetPreflightAction,
    solguardValidateMandateAction,
    solguardAuditRentDriftAction,
    solguardCompareRouteSafetyAction,
    solguardVerifyX402PaymentAction,
    solguardProbeX402EndpointAction,
    solguardVerifyX402SplitOrStreamAction,
    solguardVerifyX402ClearanceAction,
    solguardAuditX402RoleAndPqAction,
  ],
  initialize: () => {},
};
