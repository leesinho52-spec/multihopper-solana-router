import { Keypair } from "@solana/web3.js";
import { performance } from "node:perf_hooks";
import {
  SUPPORTED_TOKEN_SYMBOLS,
  buildDefaultGuardPolicy,
  computeTrmAndSolBudget,
  createPerturbedPools,
  createSeededRng,
  planOptimalMultiHopRoute,
  validateTransferPolicy,
  type RouteOptimizationResult,
  type SupportedTokenSymbol,
} from "../src/index.js";

const BENCHMARK_SEED = 20261208;
const TRADE_TIERS_USD = [500, 1500, 3500, 6000, 9000] as const;

interface ScenarioRecord {
  id: number;
  pair: string;
  tierGroup: "Deep Majors" | "Mid-Cap Bridges" | "Long-Tail Cross";
  inputToken: SupportedTokenSymbol;
  outputToken: SupportedTokenSymbol;
  amountUsd: number;
  directBps: number;
  twoHopBps: number;
  splitBps: number;
  savedVsDirectBps: number;
  savedVsTwoHopBps: number;
  usdSavedVsDirect: number;
  directWithinGuard: boolean;
  twoHopWithinGuard: boolean;
  splitWithinGuard: boolean;
  latencyMs: number;
  legCount: number;
  trmSolRequired: number;
  policyPassed: boolean;
}

function classifyPair(a: SupportedTokenSymbol, b: SupportedTokenSymbol): ScenarioRecord["tierGroup"] {
  const key = [a, b].sort().join("-");
  if (key === "SOL-USDC" || key === "SOL-mSOL") {
    return "Deep Majors";
  }
  if (key === "BONK-mSOL" || key === "BONK-JUP" || key === "JUP-mSOL") {
    return "Long-Tail Cross";
  }
  return "Mid-Cap Bridges";
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function mean(values: number[]): number {
  if (values.length === 0) return 0;
  return values.reduce((acc, v) => acc + v, 0) / values.length;
}

function round(value: number, digits = 2): number {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

function pad(str: string, width: number, rightAlign = false): string {
  return rightAlign ? str.padStart(width, " ") : str.padEnd(width, " ");
}

function runBenchmark(): void {
  const rng = createSeededRng(BENCHMARK_SEED);
  const policy = buildDefaultGuardPolicy("mainnet", {
    allowMainnet: true,
    maxSlippageBps: 100,
    maxAmountUsd: 10_000,
  });

  // Deterministic placeholder public keys for policy guard validation (no signing or RPC calls)
  const senderAddr = Keypair.generate().publicKey.toBase58();
  const destAddrs = [
    Keypair.generate().publicKey.toBase58(),
    Keypair.generate().publicKey.toBase58(),
    Keypair.generate().publicKey.toBase58(),
  ];

  // Build all 20 directed pairs across SOL/USDC/JUP/BONK/mSOL
  const directedPairs: Array<[SupportedTokenSymbol, SupportedTokenSymbol]> = [];
  for (const src of SUPPORTED_TOKEN_SYMBOLS) {
    for (const dst of SUPPORTED_TOKEN_SYMBOLS) {
      if (src !== dst) directedPairs.push([src, dst]);
    }
  }

  // Warmup V8 JIT with 5 unmeasured calls for stable deterministic latency percentiles
  for (let w = 0; w < 5; w++) {
    planOptimalMultiHopRoute({
      inputToken: "BONK",
      outputToken: "mSOL",
      amountUsd: 3500,
      maxSlippageBps: 100,
    });
  }

  const records: ScenarioRecord[] = [];
  const totalStart = performance.now();
  let scenarioId = 1;

  for (const [inputToken, outputToken] of directedPairs) {
    for (const amountUsd of TRADE_TIERS_USD) {
      const pools = createPerturbedPools(rng, 0.15);
      const t0 = performance.now();

      const plan: RouteOptimizationResult = planOptimalMultiHopRoute({
        inputToken,
        outputToken,
        amountUsd,
        maxSlippageBps: policy.maxSlippageBps,
        pools,
      });

      const activeLegs = plan.threeHopSplit.legs;
      const maxLegHops = Math.max(...activeLegs.map((l) => l.hopCount));
      const destinations = activeLegs.map((leg, idx) => ({
        wallet: destAddrs[idx % destAddrs.length],
        shareBps: leg.shareBps,
      }));

      // Enforce deterministic MultiHopper transfer policy + TRM SOL budget check
      const boundedSlippage = Math.min(policy.maxSlippageBps, Math.ceil(plan.threeHopSplit.effectiveSlippageBps));
      validateTransferPolicy(
        {
          tokenMint: plan.inputToken.mint,
          amountRaw: plan.amountRaw,
          amountTokens: plan.amountTokens,
          tokenDecimals: plan.inputToken.decimals,
          tokenSymbol: plan.inputToken.symbol,
          sourceOwner: senderAddr,
          destinations,
          hops: Math.max(1, maxLegHops),
          slippageBps: boundedSlippage,
        },
        policy,
      );

      const trmBudget = computeTrmAndSolBudget({
        estimate: {
          tier: amountUsd >= 5000 ? "pro" : "standard",
          percentFeeBps: 50,
          totalFlatFeeLamports: 42_000,
          usdEquivalent: amountUsd,
        },
        hops: Math.max(1, maxLegHops),
        destinationCount: destinations.length,
        estimatedDurationHours: 0.5,
        policy,
      });

      const latencyMs = performance.now() - t0;

      // Hard invariant assertions
      if (plan.threeHopSplit.totalShareBps !== 10_000) {
        throw new Error(`Scenario ${scenarioId}: split sum mismatch ${plan.threeHopSplit.totalShareBps}`);
      }
      if (plan.threeHopSplit.effectiveSlippageBps > plan.direct.effectiveSlippageBps + 0.01) {
        throw new Error(`Scenario ${scenarioId}: 3-hop split degraded vs direct`);
      }

      records.push({
        id: scenarioId++,
        pair: `${inputToken}->${outputToken}`,
        tierGroup: classifyPair(inputToken, outputToken),
        inputToken,
        outputToken,
        amountUsd,
        directBps: plan.direct.effectiveSlippageBps,
        twoHopBps: plan.twoHop.effectiveSlippageBps,
        splitBps: plan.threeHopSplit.effectiveSlippageBps,
        savedVsDirectBps: plan.slippageSavedVsDirectBps,
        savedVsTwoHopBps: plan.slippageSavedVsTwoHopBps,
        usdSavedVsDirect: plan.usdSavedVsDirect,
        directWithinGuard: plan.direct.withinSlippageGuard,
        twoHopWithinGuard: plan.twoHop.withinSlippageGuard,
        splitWithinGuard: plan.threeHopSplit.withinSlippageGuard,
        latencyMs,
        legCount: activeLegs.length,
        trmSolRequired: Number(trmBudget.totalSolRequired),
        policyPassed: true,
      });
    }
  }

  const totalElapsedMs = performance.now() - totalStart;
  const sortedLatencies = records.map((r) => r.latencyMs).sort((a, b) => a - b);
  const sortedDirect = records.map((r) => r.directBps).sort((a, b) => a - b);
  const sortedTwoHop = records.map((r) => r.twoHopBps).sort((a, b) => a - b);
  const sortedSplit = records.map((r) => r.splitBps).sort((a, b) => a - b);

  const avgDirectBps = mean(records.map((r) => r.directBps));
  const avgTwoHopBps = mean(records.map((r) => r.twoHopBps));
  const avgSplitBps = mean(records.map((r) => r.splitBps));
  const avgSavedVsDirectBps = mean(records.map((r) => r.savedVsDirectBps));
  const avgSavedVsTwoHopBps = mean(records.map((r) => r.savedVsTwoHopBps));
  const relImprovementVsDirectPct = avgDirectBps > 0 ? ((avgDirectBps - avgSplitBps) / avgDirectBps) * 100 : 0;
  const relImprovementVsTwoHopPct = avgTwoHopBps > 0 ? ((avgTwoHopBps - avgSplitBps) / avgTwoHopBps) * 100 : 0;

  const totalVolumeUsd = records.reduce((s, r) => s + r.amountUsd, 0);
  const totalUsdSaved = records.reduce((s, r) => s + r.usdSavedVsDirect, 0);
  const directGuardPasses = records.filter((r) => r.directWithinGuard).length;
  const twoHopGuardPasses = records.filter((r) => r.twoHopWithinGuard).length;
  const splitGuardPasses = records.filter((r) => r.splitWithinGuard).length;
  const policyPasses = records.filter((r) => r.policyPassed).length;
  const scenariosImprovedVsDirect = records.filter((r) => r.savedVsDirectBps > 0).length;
  const avgTrmSol = mean(records.map((r) => r.trmSolRequired));

  const groups: ScenarioRecord["tierGroup"][] = ["Deep Majors", "Mid-Cap Bridges", "Long-Tail Cross"];
  const groupStats = groups.map((group) => {
    const subset = records.filter((r) => r.tierGroup === group);
    const dAvg = mean(subset.map((r) => r.directBps));
    const tAvg = mean(subset.map((r) => r.twoHopBps));
    const sAvg = mean(subset.map((r) => r.splitBps));
    const savedPct = dAvg > 0 ? ((dAvg - sAvg) / dAvg) * 100 : 0;
    const usdSaved = subset.reduce((s, r) => s + r.usdSavedVsDirect, 0);
    return {
      group,
      count: subset.length,
      directAvgBps: round(dAvg, 2),
      twoHopAvgBps: round(tAvg, 2),
      splitAvgBps: round(sAvg, 2),
      savedVsDirectBps: round(dAvg - sAvg, 2),
      improvementPct: round(savedPct, 1),
      usdSaved: round(usdSaved, 2),
    };
  });

  const topSavings = [...records]
    .sort((a, b) => b.savedVsDirectBps - a.savedVsDirectBps)
    .slice(0, 5);

  console.log("================================================================================");
  console.log("  MultiHopper Solana Router: 100-Scenario Deterministic Routing Benchmark");
  console.log("================================================================================");
  console.log(`Seed: ${BENCHMARK_SEED} | Tokens: SOL, USDC, JUP, BONK, mSOL (20 pairs x 5 tiers)`);
  console.log(`Total Scenarios: ${records.length} | Simulated Volume: $${totalVolumeUsd.toLocaleString("en-US")}`);
  console.log(`Total Elapsed: ${round(totalElapsedMs, 2)} ms | Throughput: ${round((records.length / totalElapsedMs) * 1000, 1)} scenarios/sec`);
  console.log(
    `Latency (plan + policy + TRM): mean=${round(mean(sortedLatencies), 3)} ms | p50=${round(percentile(sortedLatencies, 50), 3)} ms | p95=${round(percentile(sortedLatencies, 95), 3)} ms | p99=${round(percentile(sortedLatencies, 99), 3)} ms`,
  );
  console.log("");
  console.log("Strategy Comparison (100 Scenarios):");
  console.log(
    `${pad("Strategy", 24)} | ${pad("Mean Slippage", 14, true)} | ${pad("P95 Slippage", 13, true)} | ${pad("<=100bps Guard", 15, true)}`,
  );
  console.log("-".repeat(76));
  console.log(
    `${pad("Direct 1-Hop", 24)} | ${pad(`${round(avgDirectBps, 2)} bps`, 14, true)} | ${pad(`${round(percentile(sortedDirect, 95), 2)} bps`, 13, true)} | ${pad(`${directGuardPasses}/100`, 15, true)}`,
  );
  console.log(
    `${pad("2-Hop Bridge", 24)} | ${pad(`${round(avgTwoHopBps, 2)} bps`, 14, true)} | ${pad(`${round(percentile(sortedTwoHop, 95), 2)} bps`, 13, true)} | ${pad(`${twoHopGuardPasses}/100`, 15, true)}`,
  );
  console.log(
    `${pad("3-Hop Split (Optimal)", 24)} | ${pad(`${round(avgSplitBps, 2)} bps`, 14, true)} | ${pad(`${round(percentile(sortedSplit, 95), 2)} bps`, 13, true)} | ${pad(`${splitGuardPasses}/100`, 15, true)}`,
  );
  console.log("");
  console.log("Tier Breakdown:");
  console.log(
    `${pad("Liquidity Tier", 18)} | ${pad("N", 3, true)} | ${pad("Direct", 10, true)} | ${pad("2-Hop", 10, true)} | ${pad("3-Hop Split", 11, true)} | ${pad("Saved (%)", 10, true)} | ${pad("USD Saved", 10, true)}`,
  );
  console.log("-".repeat(88));
  for (const g of groupStats) {
    console.log(
      `${pad(g.group, 18)} | ${pad(String(g.count), 3, true)} | ${pad(`${g.directAvgBps} bps`, 10, true)} | ${pad(`${g.twoHopAvgBps} bps`, 10, true)} | ${pad(`${g.splitAvgBps} bps`, 11, true)} | ${pad(`-${g.improvementPct}%`, 10, true)} | ${pad(`$${g.usdSaved.toFixed(2)}`, 10, true)}`,
    );
  }
  console.log("");
  console.log("Top 5 Slippage-Reduction Scenarios:");
  for (const r of topSavings) {
    console.log(
      `  #${String(r.id).padStart(3, "0")} ${pad(r.pair, 10)} $${String(r.amountUsd).padStart(4, " ")} | Direct=${r.directBps.toFixed(2)} bps -> 2-Hop=${r.twoHopBps.toFixed(2)} bps -> 3-Hop Split=${r.splitBps.toFixed(2)} bps (Saved ${r.savedVsDirectBps.toFixed(2)} bps / $${r.usdSavedVsDirect.toFixed(2)})`,
    );
  }
  console.log("");

  const summary = {
    seed: BENCHMARK_SEED,
    scenarios: records.length,
    totalVolumeUsd,
    policyGuardPasses: `${policyPasses}/${records.length}`,
    latencyMs: {
      total: round(totalElapsedMs, 2),
      mean: round(mean(sortedLatencies), 3),
      p50: round(percentile(sortedLatencies, 50), 3),
      p95: round(percentile(sortedLatencies, 95), 3),
      p99: round(percentile(sortedLatencies, 99), 3),
      throughputScenariosPerSec: round((records.length / totalElapsedMs) * 1000, 1),
    },
    slippageBps: {
      directMean: round(avgDirectBps, 2),
      directP95: round(percentile(sortedDirect, 95), 2),
      twoHopMean: round(avgTwoHopBps, 2),
      twoHopP95: round(percentile(sortedTwoHop, 95), 2),
      threeHopSplitMean: round(avgSplitBps, 2),
      threeHopSplitP95: round(percentile(sortedSplit, 95), 2),
      avgSavedVsDirectBps: round(avgSavedVsDirectBps, 2),
      avgSavedVsTwoHopBps: round(avgSavedVsTwoHopBps, 2),
      relativeImprovementVsDirectPct: round(relImprovementVsDirectPct, 1),
      relativeImprovementVsTwoHopPct: round(relImprovementVsTwoHopPct, 1),
    },
    guardCompliance100Bps: {
      direct: `${directGuardPasses}/100`,
      twoHop: `${twoHopGuardPasses}/100`,
      threeHopSplit: `${splitGuardPasses}/100`,
    },
    scenariosImprovedVsDirect: `${scenariosImprovedVsDirect}/100`,
    totalSimulatedUsdSaved: round(totalUsdSaved, 2),
    avgMainnetTrmSolBudget: round(avgTrmSol, 6),
    tiers: groupStats,
  };

  console.log("JSON Summary:");
  console.log(JSON.stringify(summary, null, 2));
}

runBenchmark();
