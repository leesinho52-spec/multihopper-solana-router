import { performance } from "node:perf_hooks";
import type {
  LiquidityPoolEdge,
  RouteLegPlan,
  RouteOptimizationResult,
  StrategyEvaluation,
  SupportedTokenSymbol,
  TokenDescriptor,
} from "./types.js";

export const SOLANA_TOKENS: Record<SupportedTokenSymbol, TokenDescriptor> = {
  SOL: {
    symbol: "SOL",
    name: "Wrapped SOL",
    mint: "So11111111111111111111111111111111111111112",
    decimals: 9,
    referenceUsdPrice: 168.0,
  },
  USDC: {
    symbol: "USDC",
    name: "USD Coin",
    mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    decimals: 6,
    referenceUsdPrice: 1.0,
  },
  JUP: {
    symbol: "JUP",
    name: "Jupiter",
    mint: "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
    decimals: 6,
    referenceUsdPrice: 0.92,
  },
  BONK: {
    symbol: "BONK",
    name: "Bonk",
    mint: "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
    decimals: 5,
    referenceUsdPrice: 0.000024,
  },
  mSOL: {
    symbol: "mSOL",
    name: "Marinade Staked SOL",
    mint: "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So",
    decimals: 9,
    referenceUsdPrice: 206.0,
  },
};

export const SUPPORTED_TOKEN_SYMBOLS: SupportedTokenSymbol[] = [
  "SOL",
  "USDC",
  "JUP",
  "BONK",
  "mSOL",
];

/**
 * Baseline active-tick liquidity depths (USD per side) modeled on Solana CLMM/DLMM/AMM venues.
 */
export const DEFAULT_SOLANA_POOLS: LiquidityPoolEdge[] = [
  { id: "pool-sol-usdc", tokenA: "SOL", tokenB: "USDC", venue: "Orca Whirlpool CLMM", activeDepthUsd: 3_200_000, feeBps: 4 },
  { id: "pool-sol-msol", tokenA: "SOL", tokenB: "mSOL", venue: "Meteora DLMM LST", activeDepthUsd: 2_400_000, feeBps: 2 },
  { id: "pool-usdc-jup", tokenA: "USDC", tokenB: "JUP", venue: "Raydium CLMM", activeDepthUsd: 1_200_000, feeBps: 10 },
  { id: "pool-sol-bonk", tokenA: "SOL", tokenB: "BONK", venue: "Raydium AMM v4", activeDepthUsd: 1_100_000, feeBps: 15 },
  { id: "pool-sol-jup", tokenA: "SOL", tokenB: "JUP", venue: "Meteora DLMM", activeDepthUsd: 950_000, feeBps: 12 },
  { id: "pool-usdc-bonk", tokenA: "USDC", tokenB: "BONK", venue: "Orca Whirlpool CLMM", activeDepthUsd: 650_000, feeBps: 18 },
  { id: "pool-usdc-msol", tokenA: "USDC", tokenB: "mSOL", venue: "Orca Whirlpool CLMM", activeDepthUsd: 580_000, feeBps: 10 },
  { id: "pool-jup-msol", tokenA: "JUP", tokenB: "mSOL", venue: "Raydium CLMM", activeDepthUsd: 220_000, feeBps: 25 },
  { id: "pool-jup-bonk", tokenA: "JUP", tokenB: "BONK", venue: "Meteora DLMM", activeDepthUsd: 165_000, feeBps: 25 },
  { id: "pool-bonk-msol", tokenA: "BONK", tokenB: "mSOL", venue: "Raydium AMM v4", activeDepthUsd: 140_000, feeBps: 30 },
];

export interface RoutePlanInput {
  inputToken: SupportedTokenSymbol;
  outputToken: SupportedTokenSymbol;
  amountUsd: number;
  maxSlippageBps?: number;
  pools?: LiquidityPoolEdge[];
}

function edgeKey(a: SupportedTokenSymbol, b: SupportedTokenSymbol): string {
  return a < b ? `${a}:${b}` : `${b}:${a}`;
}

function buildPoolMap(pools: LiquidityPoolEdge[]): Map<string, LiquidityPoolEdge> {
  const map = new Map<string, LiquidityPoolEdge>();
  for (const pool of pools) {
    if (!Number.isFinite(pool.activeDepthUsd) || pool.activeDepthUsd <= 0) {
      throw new Error(`Pool ${pool.id} activeDepthUsd must be positive finite, got ${pool.activeDepthUsd}.`);
    }
    if (!Number.isFinite(pool.feeBps) || pool.feeBps < 0 || pool.feeBps >= 10_000) {
      throw new Error(`Pool ${pool.id} feeBps must be in [0, 10000), got ${pool.feeBps}.`);
    }
    map.set(edgeKey(pool.tokenA, pool.tokenB), pool);
  }
  return map;
}

function isPathReachable(path: SupportedTokenSymbol[], poolMap: Map<string, LiquidityPoolEdge>): boolean {
  for (let h = 0; h < path.length - 1; h++) {
    if (!poolMap.has(edgeKey(path[h], path[h + 1]))) return false;
  }
  return true;
}

function roundBps(value: number): number {
  return Math.round(value * 100) / 100;
}

function roundUsd(value: number): number {
  return Math.round(value * 10000) / 10000;
}

/**
 * Evaluates a set of candidate paths and BPS shares with shared-edge load aggregation.
 * Shared pools accumulate total order flow across legs so liquidity is never double-counted.
 */
function evaluateSplitAllocation(
  strategy: StrategyEvaluation["strategy"],
  paths: SupportedTokenSymbol[][],
  sharesBps: number[],
  amountUsd: number,
  maxSlippageBps: number,
  poolMap: Map<string, LiquidityPoolEdge>,
): StrategyEvaluation {
  const totalShareBps = sharesBps.reduce((sum, s) => sum + s, 0);
  if (totalShareBps !== 10_000) {
    throw new Error(`Split shares must sum to 10000 bps, got ${totalShareBps}.`);
  }

  // First pass: aggregate cumulative USD flow on each shared pool edge
  const edgeLoadUsd = new Map<string, number>();
  for (let i = 0; i < paths.length; i++) {
    const share = sharesBps[i];
    if (share <= 0) continue;
    const legUsd = (amountUsd * share) / 10_000;
    const path = paths[i];
    for (let h = 0; h < path.length - 1; h++) {
      const key = edgeKey(path[h], path[h + 1]);
      edgeLoadUsd.set(key, (edgeLoadUsd.get(key) ?? 0) + legUsd);
    }
  }

  // Second pass: compute per-leg price impact using total shared-edge load
  const legs: RouteLegPlan[] = [];
  let weightedPriceImpact = 0;
  let weightedLpFee = 0;
  let legCounter = 0;

  for (let i = 0; i < paths.length; i++) {
    const share = sharesBps[i];
    if (share <= 0) continue;
    const path = paths[i];
    const allocatedUsd = (amountUsd * share) / 10_000;
    const venues: string[] = [];
    let retentionFactor = 1.0;
    let impactFactor = 1.0;
    let lpFeeSumBps = 0;

    for (let h = 0; h < path.length - 1; h++) {
      const key = edgeKey(path[h], path[h + 1]);
      const pool = poolMap.get(key);
      if (!pool) {
        throw new Error(`Missing liquidity pool for pair ${path[h]}/${path[h + 1]}`);
      }
      venues.push(pool.venue);
      const totalEdgeFlow = edgeLoadUsd.get(key) ?? allocatedUsd;
      // Constant-product marginal price impact on shared pool: q / (R + q)
      const hopImpactRatio = totalEdgeFlow / (pool.activeDepthUsd + totalEdgeFlow);
      const hopFeeRatio = pool.feeBps / 10_000;
      impactFactor *= 1 - hopImpactRatio;
      retentionFactor *= (1 - hopImpactRatio) * (1 - hopFeeRatio);
      lpFeeSumBps += pool.feeBps;
    }

    const priceImpactBps = (1 - impactFactor) * 10_000;
    const effectiveCostBps = (1 - retentionFactor) * 10_000;

    weightedPriceImpact += (share / 10_000) * priceImpactBps;
    weightedLpFee += (share / 10_000) * lpFeeSumBps;

    legs.push({
      legIndex: legCounter++,
      path,
      venues,
      hopCount: path.length - 1,
      shareBps: share,
      allocatedUsd: roundUsd(allocatedUsd),
      priceImpactBps: roundBps(priceImpactBps),
      lpFeeBps: roundBps(lpFeeSumBps),
      effectiveCostBps: roundBps(effectiveCostBps),
    });
  }

  const effectiveSlippageBps = legs.reduce(
    (sum, leg) => sum + (leg.shareBps / 10_000) * leg.effectiveCostBps,
    0,
  );
  const estimatedOutputUsd = amountUsd * (1 - effectiveSlippageBps / 10_000);

  return {
    strategy,
    legs,
    totalShareBps,
    weightedPriceImpactBps: roundBps(weightedPriceImpact),
    weightedLpFeeBps: roundBps(weightedLpFee),
    effectiveSlippageBps: roundBps(effectiveSlippageBps),
    estimatedOutputUsd: roundUsd(estimatedOutputUsd),
    withinSlippageGuard: effectiveSlippageBps <= maxSlippageBps,
  };
}

function enumerateCandidatePaths(
  input: SupportedTokenSymbol,
  output: SupportedTokenSymbol,
): {
  direct: SupportedTokenSymbol[];
  twoHop: SupportedTokenSymbol[][];
  threeHop: SupportedTokenSymbol[][];
} {
  const bridges = SUPPORTED_TOKEN_SYMBOLS.filter((s) => s !== input && s !== output);
  const twoHop: SupportedTokenSymbol[][] = bridges.map((b) => [input, b, output]);
  const threeHop: SupportedTokenSymbol[][] = [];
  for (const b1 of bridges) {
    for (const b2 of bridges) {
      if (b1 !== b2) {
        threeHop.push([input, b1, b2, output]);
      }
    }
  }
  return {
    direct: [input, output],
    twoHop,
    threeHop,
  };
}

function decimalStringToScaledBigInt(num: number, decimals: number): bigint {
  // Convert arbitrary positive finite JS number (including scientific notation like 4.16e+16)
  // into exact base-unit BigInt without exceeding Number.MAX_SAFE_INTEGER.
  const expStr = num.toExponential(15);
  const match = /^(\d)(?:\.(\d+))?e([+-]\d+)$/.exec(expStr);
  if (!match) {
    throw new Error(`Unable to convert numeric token amount to base units: ${num}`);
  }
  const intPart = match[1];
  const fracPart = match[2] ?? "";
  const exp = Number(match[3]);
  const digits = intPart + fracPart;
  const shift = exp - fracPart.length + decimals;

  if (shift >= 0) {
    return BigInt(digits) * 10n ** BigInt(shift);
  }
  const drop = -shift;
  if (drop >= digits.length) {
    return 0n;
  }
  const kept = digits.slice(0, digits.length - drop);
  const nextDigit = Number(digits[digits.length - drop] ?? "0");
  return BigInt(kept) + (nextDigit >= 5 ? 1n : 0n);
}

export function usdToBaseUnits(amountUsd: number, token: TokenDescriptor): { amountRaw: string; amountTokens: string } {
  if (!Number.isFinite(amountUsd) || amountUsd <= 0) {
    throw new Error(`amountUsd must be a positive finite number, got ${amountUsd}.`);
  }
  if (!Number.isFinite(token.referenceUsdPrice) || token.referenceUsdPrice <= 0) {
    throw new Error(`referenceUsdPrice for ${token.symbol} must be positive finite, got ${token.referenceUsdPrice}.`);
  }
  if (!Number.isInteger(token.decimals) || token.decimals < 0 || token.decimals > 18) {
    throw new Error(`decimals for ${token.symbol} must be an integer in 0..18, got ${token.decimals}.`);
  }
  const tokens = amountUsd / token.referenceUsdPrice;
  const scaled = decimalStringToScaledBigInt(tokens, token.decimals);
  const rawBig = scaled > 0n ? scaled : 1n;
  const formattedTokens = tokens >= 1000 ? tokens.toFixed(2) : tokens.toFixed(Math.min(6, token.decimals));
  return {
    amountRaw: rawBig.toString(),
    amountTokens: formattedTokens,
  };
}

/**
 * Deterministic multi-hop split router evaluating Direct 1-Hop vs 2-Hop Bridge vs 3-Hop Split
 * across SOL, USDC, JUP, BONK, and mSOL pools.
 */
export function planOptimalMultiHopRoute(input: RoutePlanInput): RouteOptimizationResult {
  const start = performance.now();

  const srcToken = SOLANA_TOKENS[input.inputToken];
  const dstToken = SOLANA_TOKENS[input.outputToken];
  if (!srcToken || !dstToken) {
    throw new Error(`Unsupported token pair: ${String(input.inputToken)} -> ${String(input.outputToken)}`);
  }
  if (input.inputToken === input.outputToken) {
    throw new Error(`inputToken and outputToken must differ (both were ${input.inputToken}).`);
  }
  if (!Number.isFinite(input.amountUsd) || input.amountUsd <= 0) {
    throw new Error(`amountUsd must be a positive finite number, got ${input.amountUsd}.`);
  }

  const maxSlippageBps = input.maxSlippageBps ?? 100;
  if (!Number.isFinite(maxSlippageBps) || maxSlippageBps <= 0 || maxSlippageBps > 10_000) {
    throw new Error(`maxSlippageBps must be a finite number in (0, 10000], got ${maxSlippageBps}.`);
  }

  const pools = input.pools ?? DEFAULT_SOLANA_POOLS;
  if (pools.length === 0) {
    throw new Error(`No reachable liquidity route between ${input.inputToken} and ${input.outputToken}: pools list is empty.`);
  }
  const poolMap = buildPoolMap(pools);
  const candidates = enumerateCandidatePaths(input.inputToken, input.outputToken);

  const reachableDirect = isPathReachable(candidates.direct, poolMap);
  const reachableTwoHop = candidates.twoHop.filter((p) => isPathReachable(p, poolMap));
  const reachableThreeHop = candidates.threeHop.filter((p) => isPathReachable(p, poolMap));

  if (!reachableDirect && reachableTwoHop.length === 0 && reachableThreeHop.length === 0) {
    throw new Error(`No reachable liquidity route between ${input.inputToken} and ${input.outputToken}.`);
  }

  // 1. Direct 1-Hop strategy (or fallback sentinel when direct pool is absent on sparse graph)
  const directEval: StrategyEvaluation | undefined = reachableDirect
    ? evaluateSplitAllocation(
        "direct_1hop",
        [candidates.direct],
        [10_000],
        input.amountUsd,
        maxSlippageBps,
        poolMap,
      )
    : undefined;

  // 2. Best single 2-Hop Bridge strategy
  const rankedTwoHop = reachableTwoHop
    .map((path) => ({
      path,
      evalResult: evaluateSplitAllocation("bridge_2hop", [path], [10_000], input.amountUsd, maxSlippageBps, poolMap),
    }))
    .sort((a, b) => a.evalResult.effectiveSlippageBps - b.evalResult.effectiveSlippageBps);

  // 3. Best single 3-Hop Bridge strategy
  const rankedThreeHop = reachableThreeHop
    .map((path) => ({
      path,
      evalResult: evaluateSplitAllocation("split_3hop", [path], [10_000], input.amountUsd, maxSlippageBps, poolMap),
    }))
    .sort((a, b) => a.evalResult.effectiveSlippageBps - b.evalResult.effectiveSlippageBps);

  // Collect all reachable candidate paths ranked by standalone slippage for split optimization
  const allSingleRanked: Array<{ path: SupportedTokenSymbol[]; evalResult: StrategyEvaluation }> = [];
  if (directEval) allSingleRanked.push({ path: candidates.direct, evalResult: directEval });
  allSingleRanked.push(...rankedTwoHop, ...rankedThreeHop);
  allSingleRanked.sort((a, b) => a.evalResult.effectiveSlippageBps - b.evalResult.effectiveSlippageBps);

  const direct: StrategyEvaluation = directEval ?? {
    ...allSingleRanked[0].evalResult,
    strategy: "direct_1hop",
  };
  const bestTwoHop: StrategyEvaluation = rankedTwoHop[0]?.evalResult ?? {
    ...allSingleRanked[0].evalResult,
    strategy: "bridge_2hop",
  };

  // Build candidate 2-leg or 3-leg pools safely even on sparse graphs
  const triads: SupportedTokenSymbol[][][] = [];
  if (rankedTwoHop.length >= 2 && (directEval || rankedThreeHop.length >= 1)) {
    const thirdLeg =
      directEval && (rankedThreeHop.length === 0 || directEval.effectiveSlippageBps <= rankedThreeHop[0].evalResult.effectiveSlippageBps)
        ? candidates.direct
        : rankedThreeHop[0].path;
    triads.push([rankedTwoHop[0].path, rankedTwoHop[1].path, thirdLeg]);
  }
  if (directEval && rankedTwoHop.length >= 1 && rankedThreeHop.length >= 1) {
    triads.push([candidates.direct, rankedTwoHop[0].path, rankedThreeHop[0].path]);
  }
  if (triads.length === 0) {
    const distinctPaths: SupportedTokenSymbol[][] = [];
    const seenPathKey = new Set<string>();
    for (const item of allSingleRanked) {
      const k = item.path.join("->");
      if (!seenPathKey.has(k)) {
        seenPathKey.add(k);
        distinctPaths.push(item.path);
      }
      if (distinctPaths.length === 3) break;
    }
    triads.push(distinctPaths);
  }

  let bestSplit: StrategyEvaluation = {
    ...allSingleRanked[0].evalResult,
    strategy: "split_3hop",
  };

  for (const legSet of triads) {
    if (legSet.length === 1) {
      const candidate = evaluateSplitAllocation("split_3hop", legSet, [10_000], input.amountUsd, maxSlippageBps, poolMap);
      if (candidate.effectiveSlippageBps < bestSplit.effectiveSlippageBps) {
        bestSplit = candidate;
      }
      continue;
    }
    if (legSet.length === 2) {
      let bestW0 = 5000;
      for (let w0 = 0; w0 <= 10_000; w0 += 500) {
        const candidate = evaluateSplitAllocation("split_3hop", legSet, [w0, 10_000 - w0], input.amountUsd, maxSlippageBps, poolMap);
        if (candidate.effectiveSlippageBps < bestSplit.effectiveSlippageBps) {
          bestSplit = candidate;
          bestW0 = w0;
        }
      }
      for (let w0 = Math.max(0, bestW0 - 400); w0 <= Math.min(10_000, bestW0 + 400); w0 += 100) {
        const candidate = evaluateSplitAllocation("split_3hop", legSet, [w0, 10_000 - w0], input.amountUsd, maxSlippageBps, poolMap);
        if (candidate.effectiveSlippageBps < bestSplit.effectiveSlippageBps) {
          bestSplit = candidate;
        }
      }
      continue;
    }
    // 3-leg simplex coarse-to-fine grid search (500 bps -> 100 bps refine)
    let bestW0 = 5000;
    let bestW1 = 3000;
    for (let w0 = 0; w0 <= 10_000; w0 += 500) {
      for (let w1 = 0; w1 <= 10_000 - w0; w1 += 500) {
        const w2 = 10_000 - w0 - w1;
        const candidate = evaluateSplitAllocation(
          "split_3hop",
          legSet,
          [w0, w1, w2],
          input.amountUsd,
          maxSlippageBps,
          poolMap,
        );
        if (candidate.effectiveSlippageBps < bestSplit.effectiveSlippageBps) {
          bestSplit = candidate;
          bestW0 = w0;
          bestW1 = w1;
        }
      }
    }
    const minW0 = Math.max(0, bestW0 - 400);
    const maxW0 = Math.min(10_000, bestW0 + 400);
    const minW1 = Math.max(0, bestW1 - 400);
    const maxW1 = Math.min(10_000, bestW1 + 400);
    for (let w0 = minW0; w0 <= maxW0; w0 += 100) {
      for (let w1 = minW1; w1 <= Math.min(maxW1, 10_000 - w0); w1 += 100) {
        const w2 = 10_000 - w0 - w1;
        const candidate = evaluateSplitAllocation(
          "split_3hop",
          legSet,
          [w0, w1, w2],
          input.amountUsd,
          maxSlippageBps,
          poolMap,
        );
        if (candidate.effectiveSlippageBps < bestSplit.effectiveSlippageBps) {
          bestSplit = candidate;
        }
      }
    }
  }

  const allStrategies = [direct, bestTwoHop, bestSplit];
  allStrategies.sort((a, b) => a.effectiveSlippageBps - b.effectiveSlippageBps);
  const recommended = allStrategies[0];

  const slippageSavedVsDirectBps = roundBps(Math.max(0, direct.effectiveSlippageBps - bestSplit.effectiveSlippageBps));
  const slippageSavedVsTwoHopBps = roundBps(Math.max(0, bestTwoHop.effectiveSlippageBps - bestSplit.effectiveSlippageBps));
  const usdSavedVsDirect = roundUsd(Math.max(0, bestSplit.estimatedOutputUsd - direct.estimatedOutputUsd));
  const { amountRaw, amountTokens } = usdToBaseUnits(input.amountUsd, srcToken);

  return {
    inputToken: srcToken,
    outputToken: dstToken,
    amountUsd: roundUsd(input.amountUsd),
    amountRaw,
    amountTokens,
    maxSlippageBps,
    direct,
    twoHop: bestTwoHop,
    threeHopSplit: bestSplit,
    recommended,
    slippageSavedVsDirectBps,
    slippageSavedVsTwoHopBps,
    usdSavedVsDirect,
    planningLatencyMs: Math.round((performance.now() - start) * 1000) / 1000,
  };
}

/**
 * Deterministic Mulberry32 PRNG for reproducible liquidity stress scenarios in benchmarks.
 */
export function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

export function createPerturbedPools(rng: () => number, jitterPct = 0.15): LiquidityPoolEdge[] {
  return DEFAULT_SOLANA_POOLS.map((pool) => {
    const factor = 1 + (rng() * 2 - 1) * jitterPct;
    return {
      ...pool,
      activeDepthUsd: Math.max(10_000, Math.round(pool.activeDepthUsd * factor)),
    };
  });
}
