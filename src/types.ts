import type { Connection, Transaction, VersionedTransaction } from "@solana/web3.js";
import type { z } from "zod";

/**
 * Structural interfaces matching `solana-agent-kit` v2 (`packages/core/src/types`)
 * so `MultiHopperPlugin` plugs directly into `SolanaAgentKit.use(...)` and `@solana-agent-kit/adapter-mcp`.
 */
export interface SolanaWalletLike {
  publicKey: { toBase58(): string };
  signTransaction<T extends Transaction | VersionedTransaction>(tx: T): Promise<T>;
  signAllTransactions?<T extends Transaction | VersionedTransaction>(txs: T[]): Promise<T[]>;
  sendTransaction?<T extends Transaction | VersionedTransaction>(tx: T): Promise<string>;
}

export interface SolanaAgentKitLike {
  connection: Connection;
  wallet: SolanaWalletLike;
  config: Record<string, unknown>;
}

export interface ActionExample {
  input: Record<string, unknown>;
  output: Record<string, unknown>;
  explanation: string;
}

export type Handler = (
  agent: SolanaAgentKitLike,
  input: Record<string, unknown>,
) => Promise<Record<string, unknown>>;

export interface Action {
  name: string;
  similes: string[];
  description: string;
  examples: ActionExample[][];
  schema: z.ZodType<unknown>;
  handler: Handler;
}

export interface Plugin {
  name: string;
  methods: Record<string, unknown>;
  actions: Action[];
  initialize(agent: SolanaAgentKitLike): void;
}

export type MultiHopperNetwork = "devnet" | "mainnet";

export interface MultiHopperDestination {
  wallet: string;
  shareBps: number;
}

export interface CustomHopStep {
  wallet: string;
  waitSeconds?: number;
}

export interface EstimateRequest {
  tokenMint: string;
  amountRaw: string;
  tokenDecimals: number;
  hops: number;
}

export interface EstimateResponse {
  tier: string;
  percentFeeBps: number;
  totalFlatFeeLamports: number;
  usdEquivalent: number;
  /** Optional quote creation timestamp in Unix ms for stale-quote enforcement */
  quotedAtMs?: number;
  /** Optional explicit quote expiry timestamp in Unix ms */
  expiresAtMs?: number;
}

export interface CreateTransferRequest {
  tokenMint: string;
  amountRaw: string;
  amountTokens: string;
  tokenDecimals: number;
  tokenSymbol: string;
  sourceOwner: string;
  recipientWallet?: string;
  destinations?: MultiHopperDestination[];
  hops?: number;
  routeTemplateId?: string;
  route?: CustomHopStep[];
  slippageBps?: number;
}

export interface TransferRecord {
  id: string | number;
  status: string;
  phase?: string;
  hops?: number;
  completedHops?: number;
  txSignatures?: string[];
  errorCode?: string;
  errorMessage?: string;
}

export interface PreparedTxs {
  keeperFundingTx: string | null;
  routeInitTxs: Array<string | { base64: string }>;
  orchestratorInitTx: string | null;
  sessionInitTxs: string[];
  dispersionInitTxs?: string[];
  recentBlockhash: string;
  lastValidBlockHeight: number;
  resume?: {
    routeAlreadyDeployed: boolean;
    existingHopCount: number;
    totalHops: number;
  };
}

export interface PrepareTransferResponse {
  transfer: TransferRecord;
  preparedTxs: PreparedTxs;
}

export interface ConfirmBroadcastRequest {
  keeperFundingSignature?: string;
  routeInitSignatures: string[];
  orchestratorInitSignature?: string;
  sessionInitSignatures?: string[];
  dispersionInitSignatures?: string[];
}

export interface HopLibraryEntry {
  id: string;
  label: string;
  wallet: string;
  tier: string;
  verified: boolean;
}

export interface RouteTemplate {
  id: string;
  name: string;
  hops: CustomHopStep[];
  createdAt: string;
}

export interface GuardPolicy {
  network: MultiHopperNetwork;
  allowMainnet: boolean;
  maxSlippageBps: number;
  maxFeeBps: number;
  maxAmountUsd: number;
  minHops: number;
  maxHops: number;
  maxDestinations: number;
  trmFeeLamportsPerWallet: number;
  txBaseFeeBufferLamports: number;
  /** Maximum accepted quote age in milliseconds when quotedAtMs is supplied (default 30_000 ms) */
  maxQuoteAgeMs?: number;
  /** Reject circular self-transfers where sourceOwner matches recipient or any destination (default true) */
  forbidCircularSelfTransfer?: boolean;
}

export interface TrmBudgetBreakdown {
  screenedWallets: number;
  doubleScreenLikely: boolean;
  trmScreeningLamports: number;
  flatFeeLamports: number;
  txBufferLamports: number;
  totalSolLamportsRequired: number;
  totalSolRequired: string;
}

export type SupportedTokenSymbol = "SOL" | "USDC" | "JUP" | "BONK" | "mSOL";

export interface TokenDescriptor {
  symbol: SupportedTokenSymbol;
  name: string;
  mint: string;
  decimals: number;
  referenceUsdPrice: number;
}

export interface LiquidityPoolEdge {
  id: string;
  tokenA: SupportedTokenSymbol;
  tokenB: SupportedTokenSymbol;
  venue: string;
  activeDepthUsd: number;
  feeBps: number;
}

export interface RouteLegPlan {
  legIndex: number;
  path: SupportedTokenSymbol[];
  venues: string[];
  hopCount: number;
  shareBps: number;
  allocatedUsd: number;
  priceImpactBps: number;
  lpFeeBps: number;
  effectiveCostBps: number;
}

export interface StrategyEvaluation {
  strategy: "direct_1hop" | "bridge_2hop" | "split_3hop";
  legs: RouteLegPlan[];
  totalShareBps: number;
  weightedPriceImpactBps: number;
  weightedLpFeeBps: number;
  effectiveSlippageBps: number;
  estimatedOutputUsd: number;
  withinSlippageGuard: boolean;
}

export interface RouteOptimizationResult {
  inputToken: TokenDescriptor;
  outputToken: TokenDescriptor;
  amountUsd: number;
  amountRaw: string;
  amountTokens: string;
  maxSlippageBps: number;
  direct: StrategyEvaluation;
  twoHop: StrategyEvaluation;
  threeHopSplit: StrategyEvaluation;
  recommended: StrategyEvaluation;
  slippageSavedVsDirectBps: number;
  slippageSavedVsTwoHopBps: number;
  usdSavedVsDirect: number;
  planningLatencyMs: number;
}
