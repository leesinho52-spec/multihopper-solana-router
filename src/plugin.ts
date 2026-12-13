import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { MultiHopperClient } from "./client.js";
import { buildDefaultGuardPolicy, computeTrmAndSolBudget, verifyMultiHopperWebhook } from "./guards.js";
import { planOptimalMultiHopRoute } from "./optimizer.js";
import { MultiHopperRouter } from "./signer.js";
import type { Action, MultiHopperNetwork, Plugin, SolanaAgentKitLike, SupportedTokenSymbol } from "./types.js";

function resolveClient(agent: SolanaAgentKitLike, networkOverride?: MultiHopperNetwork): MultiHopperClient {
  const otherKeys = (agent.config.OTHER_API_KEYS ?? {}) as Record<string, string | undefined>;
  const apiKey =
    (typeof agent.config.MULTIHOPPER_API_KEY === "string" ? agent.config.MULTIHOPPER_API_KEY : undefined) ??
    otherKeys.MULTIHOPPER_API_KEY ??
    process.env.MULTIHOPPER_API_KEY ??
    "";
  const network =
    networkOverride ??
    (agent.config.MULTIHOPPER_NETWORK as MultiHopperNetwork | undefined) ??
    (process.env.MULTIHOPPER_NETWORK as MultiHopperNetwork | undefined) ??
    "devnet";
  const baseUrl =
    (typeof agent.config.MULTIHOPPER_BASE_URL === "string" ? agent.config.MULTIHOPPER_BASE_URL : undefined) ??
    process.env.MULTIHOPPER_BASE_URL;
  return new MultiHopperClient({
    apiKey,
    network,
    allowMainnet: process.env.MULTIHOPPER_ALLOW_MAINNET === "true",
    baseUrl,
  });
}

const estimateSchema = z.object({
  tokenMint: z.string().min(32),
  amountRaw: z.string().regex(/^[1-9]\d*$/),
  tokenDecimals: z.number().int().min(0).max(18),
  hops: z.number().int().min(1).max(64).default(3),
  destinationCount: z.number().int().min(1).max(20).default(1),
  estimatedDurationHours: z.number().positive().default(0.5),
  network: z.enum(["devnet", "mainnet"]).optional(),
});

const executeRouteSchema = z.object({
  tokenMint: z.string().min(32),
  amountRaw: z.string().regex(/^[1-9]\d*$/),
  amountTokens: z.string().min(1),
  tokenDecimals: z.number().int().min(0).max(18),
  tokenSymbol: z.string().min(1),
  recipientWallet: z.string().min(32).optional(),
  destinations: z
    .array(z.object({ wallet: z.string().min(32), shareBps: z.number().int().positive() }))
    .max(20)
    .optional(),
  hops: z.number().int().min(1).max(64).default(3),
  slippageBps: z.number().int().min(0).max(100).default(50),
  dryRun: z.boolean().default(true),
  network: z.enum(["devnet", "mainnet"]).optional(),
});

const getStatusSchema = z.object({
  transferId: z.union([z.string().min(1), z.number().int().positive()]),
  network: z.enum(["devnet", "mainnet"]).optional(),
});

const hopLibrarySchema = z.object({
  network: z.enum(["devnet", "mainnet"]).optional(),
});

const tokenSymbolEnum = z.enum(["SOL", "USDC", "JUP", "BONK", "mSOL"]);

const planOptimalRouteSchema = z.object({
  inputToken: tokenSymbolEnum,
  outputToken: tokenSymbolEnum,
  amountUsd: z.number().positive().max(10_000),
  maxSlippageBps: z.number().int().min(1).max(100).default(100),
});

const verifyWebhookSchema = z.object({
  rawPayload: z.string(),
  signature: z.string(),
  secret: z.string().min(1),
});

export const multihopperPlanOptimalRouteAction: Action = {
  name: "MULTIHOPPER_PLAN_OPTIMAL_ROUTE",
  similes: ["plan multihopper split route", "optimize solana multi-hop slippage", "compare direct vs split route"],
  description:
    "Compute deterministic Direct 1-Hop vs 2-Hop Bridge vs 3-Hop Split allocation across SOL/USDC/JUP/BONK/mSOL with shared-edge liquidity accounting and 10,000 bps split validation.",
  examples: [
    [
      {
        input: {
          inputToken: "BONK",
          outputToken: "mSOL",
          amountUsd: 3500,
          maxSlippageBps: 100,
        },
        output: {
          status: "success",
          recommendedStrategy: "split_3hop",
          totalShareBps: 10000,
        },
        explanation: "Plans an optimal 3-hop split route from BONK to mSOL under a 100 bps guard ceiling.",
      },
    ],
  ],
  schema: planOptimalRouteSchema,
  handler: async (_agent, rawInput) => {
    const input = planOptimalRouteSchema.parse(rawInput);
    const plan = planOptimalMultiHopRoute({
      inputToken: input.inputToken as SupportedTokenSymbol,
      outputToken: input.outputToken as SupportedTokenSymbol,
      amountUsd: input.amountUsd,
      maxSlippageBps: input.maxSlippageBps,
    });
    return { status: "success", plan };
  },
};

export const multihopperEstimateAction: Action = {
  name: "MULTIHOPPER_ESTIMATE_ROUTE",
  similes: ["estimate multihopper fee", "quote multihopper route", "check trm screening budget"],
  description:
    "Quote MultiHopper protocol fee, tier, USD equivalent, and TRM compliance SOL screening requirement.",
  examples: [
    [
      {
        input: {
          tokenMint: "So11111111111111111111111111111111111111112",
          amountRaw: "1000000000",
          tokenDecimals: 9,
          hops: 5,
        },
        output: {
          status: "success",
          tier: "standard",
          percentFeeBps: 50,
          totalSolRequired: "0.000292",
        },
        explanation: "Estimates a 5-hop 1 SOL route on devnet with TRM budget breakdown.",
      },
    ],
  ],
  schema: estimateSchema,
  handler: async (agent, rawInput) => {
    const input = estimateSchema.parse(rawInput);
    const client = resolveClient(agent, input.network);
    const policy = buildDefaultGuardPolicy(client.network);
    const estimate = await client.estimateFees({
      tokenMint: input.tokenMint,
      amountRaw: input.amountRaw,
      tokenDecimals: input.tokenDecimals,
      hops: input.hops,
    });
    const trmBudget = computeTrmAndSolBudget({
      estimate,
      hops: input.hops,
      destinationCount: input.destinationCount,
      estimatedDurationHours: input.estimatedDurationHours,
      policy,
    });
    return { status: "success", estimate, trmBudget };
  },
};

export const multihopperHopLibraryAction: Action = {
  name: "MULTIHOPPER_GET_HOP_LIBRARY",
  similes: ["list multihopper hops", "get vetted hop wallets"],
  description: "Fetch vetted intermediate hop wallets from GET /api/v1/hop-library.",
  examples: [
    [
      {
        input: { network: "devnet" },
        output: { status: "success", hops: [] },
        explanation: "Retrieves verified hop wallets for custom routing.",
      },
    ],
  ],
  schema: hopLibrarySchema,
  handler: async (agent, rawInput) => {
    const input = hopLibrarySchema.parse(rawInput);
    const client = resolveClient(agent, input.network);
    const res = await client.getHopLibrary();
    return { status: "success", ...res };
  },
};

export const multihopperExecuteRouteAction: Action = {
  name: "MULTIHOPPER_EXECUTE_ROUTE",
  similes: ["route tokens via multihopper", "execute multihopper transfer", "send private routed solana transfer"],
  description:
    "Validate slippage/TRM guards, quote MultiHopper fees, and execute the two-phase keeperFundingTx + routeInit broadcast sequence (dryRun=true by default).",
  examples: [
    [
      {
        input: {
          tokenMint: "So11111111111111111111111111111111111111112",
          amountRaw: "1000000000",
          amountTokens: "1.0",
          tokenDecimals: 9,
          tokenSymbol: "SOL",
          recipientWallet: "11111111111111111111111111111111",
          hops: 3,
          dryRun: true,
        },
        output: { status: "dry_run_passed", dryRun: true },
        explanation: "Runs deterministic preflight guards and fee estimation without signing.",
      },
    ],
  ],
  schema: executeRouteSchema,
  handler: async (agent, rawInput) => {
    const input = executeRouteSchema.parse(rawInput);
    const client = resolveClient(agent, input.network);
    const router = new MultiHopperRouter(client, agent.connection, agent.wallet);
    const result = await router.execute(
      {
        tokenMint: input.tokenMint,
        amountRaw: input.amountRaw,
        amountTokens: input.amountTokens,
        tokenDecimals: input.tokenDecimals,
        tokenSymbol: input.tokenSymbol,
        sourceOwner: agent.wallet.publicKey.toBase58(),
        recipientWallet: input.recipientWallet,
        destinations: input.destinations,
        hops: input.hops,
        slippageBps: input.slippageBps,
      },
      { dryRun: input.dryRun },
    );
    return { ...result };
  },
};

export const multihopperGetStatusAction: Action = {
  name: "MULTIHOPPER_GET_STATUS",
  similes: ["check multihopper transfer", "poll multihopper route"],
  description: "Poll a MultiHopper transfer status and phase via GET /api/v1/transfers/:id.",
  examples: [
    [
      {
        input: { transferId: 42 },
        output: { status: "success", transfer: { id: 42, status: "completed" } },
        explanation: "Polls current lifecycle phase of transfer 42.",
      },
    ],
  ],
  schema: getStatusSchema,
  handler: async (agent, rawInput) => {
    const input = getStatusSchema.parse(rawInput);
    const client = resolveClient(agent, input.network);
    const res = await client.getTransfer(input.transferId);
    return { status: "success", ...res };
  },
};

export const multihopperVerifyWebhookAction: Action = {
  name: "MULTIHOPPER_VERIFY_WEBHOOK",
  similes: ["verify multihopper signature", "check webhook hmac"],
  description: "Verify HMAC-SHA256 x-multihopper-signature header in constant time.",
  examples: [
    [
      {
        input: { rawPayload: "{}", signature: "deadbeef", secret: "whsec_demo" },
        output: { status: "success", valid: false },
        explanation: "Returns boolean signature validity using crypto.timingSafeEqual.",
      },
    ],
  ],
  schema: verifyWebhookSchema,
  handler: async (_agent, rawInput) => {
    const input = verifyWebhookSchema.parse(rawInput);
    const valid = verifyMultiHopperWebhook(input.rawPayload, input.signature, input.secret);
    return { status: "success", valid };
  },
};

/**
 * Drop-in `solana-agent-kit` v2 Plugin (`agent.use(MultiHopperPlugin)`).
 */
export const MultiHopperPlugin: Plugin = {
  name: "multihopper",
  methods: {
    planOptimalMultiHopperRoute: (agent: SolanaAgentKitLike, input: Record<string, unknown>) =>
      multihopperPlanOptimalRouteAction.handler(agent, input),
    estimateMultiHopperRoute: (agent: SolanaAgentKitLike, input: Record<string, unknown>) =>
      multihopperEstimateAction.handler(agent, input),
    getMultiHopperHopLibrary: (agent: SolanaAgentKitLike, input: Record<string, unknown>) =>
      multihopperHopLibraryAction.handler(agent, input),
    executeMultiHopperRoute: (agent: SolanaAgentKitLike, input: Record<string, unknown>) =>
      multihopperExecuteRouteAction.handler(agent, input),
    getMultiHopperStatus: (agent: SolanaAgentKitLike, input: Record<string, unknown>) =>
      multihopperGetStatusAction.handler(agent, input),
    verifyMultiHopperWebhook,
  },
  actions: [
    multihopperPlanOptimalRouteAction,
    multihopperEstimateAction,
    multihopperHopLibraryAction,
    multihopperExecuteRouteAction,
    multihopperGetStatusAction,
    multihopperVerifyWebhookAction,
  ],
  initialize: () => {
    // Methods accept explicit agent context or run via executeAction(action, agent, input).
  },
};

/**
 * Helper matching `@solana-agent-kit/adapter-mcp` to expose every MultiHopper Action on an MCP server.
 */
export function createMultiHopperMcpServer(agent: SolanaAgentKitLike): McpServer {
  const server = new McpServer({ name: "multihopper-solana-router", version: "1.0.0" });
  for (const action of MultiHopperPlugin.actions) {
    const shape =
      action.schema instanceof z.ZodObject ? (action.schema.shape as Record<string, z.ZodTypeAny>) : {};
    server.registerTool(
      action.name,
      {
        description: action.description,
        inputSchema: shape,
      },
      async (input: Record<string, unknown>) => {
        try {
          const parsed = action.schema.parse(input) as Record<string, unknown>;
          const out = await action.handler(agent, parsed);
          return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return { isError: true, content: [{ type: "text", text: msg }] };
        }
      },
    );
  }
  return server;
}
