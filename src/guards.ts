import crypto from "node:crypto";
import { PublicKey } from "@solana/web3.js";
import type {
  CreateTransferRequest,
  EstimateResponse,
  GuardPolicy,
  MultiHopperNetwork,
  TrmBudgetBreakdown,
} from "./types.js";

export const DEFAULT_ENDPOINTS: Record<MultiHopperNetwork, string> = {
  devnet: "https://devnet.multihopper.com",
  mainnet: "https://multihopper.com",
};

export const LAMPORTS_PER_SOL = 1_000_000_000;
export const TRM_MAINNET_LAMPORTS_PER_WALLET = 2_000_000; // 0.002 SOL per screened wallet

export function buildDefaultGuardPolicy(
  network: MultiHopperNetwork = "devnet",
  overrides: Partial<GuardPolicy> = {},
): GuardPolicy {
  return {
    network,
    allowMainnet: overrides.allowMainnet ?? process.env.MULTIHOPPER_ALLOW_MAINNET === "true",
    maxSlippageBps: overrides.maxSlippageBps ?? 100, // 1.00% hard slippage ceiling
    maxFeeBps: overrides.maxFeeBps ?? 75, // 0.75% max protocol fee ceiling (standard is 50 bps)
    maxAmountUsd: overrides.maxAmountUsd ?? 10_000,
    minHops: overrides.minHops ?? 1,
    maxHops: overrides.maxHops ?? 64, // RouteConfig limit: up to 64 hops
    maxDestinations: overrides.maxDestinations ?? 20, // Multi-destination API limit: up to 20
    trmFeeLamportsPerWallet:
      overrides.trmFeeLamportsPerWallet ??
      (network === "mainnet" ? TRM_MAINNET_LAMPORTS_PER_WALLET : 0),
    txBaseFeeBufferLamports: overrides.txBaseFeeBufferLamports ?? 250_000, // 0.00025 SOL tx fee cushion
    maxQuoteAgeMs: overrides.maxQuoteAgeMs ?? 30_000,
    forbidCircularSelfTransfer: overrides.forbidCircularSelfTransfer ?? true,
  };
}

export function assertValidSolanaAddress(value: string, label: string): PublicKey {
  try {
    return new PublicKey(value);
  } catch {
    throw new Error(`${label} is not a valid Solana base58 public key: ${value}`);
  }
}

export function assertNetworkAndApiKey(
  network: MultiHopperNetwork,
  apiKey: string,
  allowMainnet: boolean,
): void {
  const key = apiKey.trim();
  if (!key) {
    throw new Error("MultiHopper API key is required (mh_test_... for devnet or mh_live_... for mainnet).");
  }
  if (network === "mainnet") {
    if (!allowMainnet) {
      throw new Error(
        "Mainnet MultiHopper routing is blocked by default. Set MULTIHOPPER_ALLOW_MAINNET=true to authorize live routing.",
      );
    }
    if (!key.startsWith("mh_live_")) {
      throw new Error("Mainnet endpoint requires an mh_live_ API key; keys are not interchangeable.");
    }
  } else if (key.startsWith("mh_live_")) {
    throw new Error("Refusing to send an mh_live_ production key to the devnet endpoint.");
  }
}

export function validateTransferPolicy(req: CreateTransferRequest, policy: GuardPolicy): void {
  assertValidSolanaAddress(req.tokenMint, "tokenMint");
  const sourceKey = assertValidSolanaAddress(req.sourceOwner, "sourceOwner").toBase58();
  const forbidCircular = policy.forbidCircularSelfTransfer ?? true;

  if (!Number.isInteger(req.tokenDecimals) || req.tokenDecimals < 0 || req.tokenDecimals > 18) {
    throw new Error(`tokenDecimals must be an integer between 0 and 18, got: ${req.tokenDecimals}`);
  }
  if (!req.tokenSymbol || !req.tokenSymbol.trim()) {
    throw new Error("tokenSymbol is required.");
  }

  if (!/^[1-9]\d*$/.test(req.amountRaw)) {
    throw new Error(`amountRaw must be a positive integer string in base units, got: ${req.amountRaw}`);
  }

  if (req.recipientWallet && req.destinations && req.destinations.length > 0) {
    throw new Error("Specify either recipientWallet or destinations[], not both.");
  }

  if (!req.recipientWallet && (!req.destinations || req.destinations.length === 0)) {
    throw new Error("Either recipientWallet or at least one destination is required.");
  }

  if (req.recipientWallet) {
    const recipientKey = assertValidSolanaAddress(req.recipientWallet, "recipientWallet").toBase58();
    if (forbidCircular && recipientKey === sourceKey) {
      throw new Error("Circular self-transfer rejected: recipientWallet cannot equal sourceOwner.");
    }
  }

  if (req.destinations) {
    if (req.destinations.length > policy.maxDestinations) {
      throw new Error(
        `destinations count ${req.destinations.length} exceeds limit of ${policy.maxDestinations}.`,
      );
    }
    let totalShare = 0;
    const seenWallets = new Set<string>();
    for (const [idx, dest] of req.destinations.entries()) {
      const destKey = assertValidSolanaAddress(dest.wallet, `destinations[${idx}].wallet`).toBase58();
      if (forbidCircular && destKey === sourceKey) {
        throw new Error(`Circular self-transfer rejected: destinations[${idx}].wallet cannot equal sourceOwner.`);
      }
      if (seenWallets.has(destKey)) {
        throw new Error(`Duplicate destination wallet at destinations[${idx}]: ${destKey}`);
      }
      seenWallets.add(destKey);
      if (!Number.isInteger(dest.shareBps) || dest.shareBps <= 0) {
        throw new Error(`destinations[${idx}].shareBps must be a positive integer.`);
      }
      totalShare += dest.shareBps;
    }
    if (totalShare !== 10_000) {
      throw new Error(`destinations shareBps must sum to 10000 bps, got ${totalShare}.`);
    }
  }

  if (req.route !== undefined && req.route.length === 0) {
    throw new Error("Custom route cannot be empty; provide 1..64 hops or omit route.");
  }

  const hopCount = req.route ? req.route.length : (req.hops ?? 3);
  if (!Number.isInteger(hopCount) || hopCount < policy.minHops || hopCount > policy.maxHops) {
    throw new Error(`hops ${hopCount} must be an integer between ${policy.minHops} and ${policy.maxHops}.`);
  }

  if (req.route) {
    for (const [idx, hop] of req.route.entries()) {
      assertValidSolanaAddress(hop.wallet, `route[${idx}].wallet`);
      if (hop.waitSeconds !== undefined && (hop.waitSeconds < 0 || !Number.isFinite(hop.waitSeconds))) {
        throw new Error(`route[${idx}].waitSeconds must be non-negative.`);
      }
    }
  }

  const slippageBps = req.slippageBps ?? 50;
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps > policy.maxSlippageBps) {
    throw new Error(
      `slippageBps ${slippageBps} exceeds deterministic policy ceiling ${policy.maxSlippageBps} bps.`,
    );
  }
}

export function assertFreshQuote(
  estimate: EstimateResponse,
  policy: GuardPolicy,
  nowMs: number = Date.now(),
): void {
  const maxQuoteAgeMs = policy.maxQuoteAgeMs ?? 30_000;
  if (estimate.expiresAtMs !== undefined) {
    if (!Number.isFinite(estimate.expiresAtMs)) {
      throw new Error(`Quote expiresAtMs is invalid: ${estimate.expiresAtMs}`);
    }
    if (nowMs > estimate.expiresAtMs) {
      throw new Error(
        `Stale quote rejected: expired at ${estimate.expiresAtMs} ms (now=${nowMs} ms).`,
      );
    }
  }
  if (estimate.quotedAtMs !== undefined) {
    if (!Number.isFinite(estimate.quotedAtMs)) {
      throw new Error(`Quote quotedAtMs is invalid: ${estimate.quotedAtMs}`);
    }
    const ageMs = nowMs - estimate.quotedAtMs;
    if (ageMs > maxQuoteAgeMs) {
      throw new Error(
        `Stale quote rejected: quote age ${ageMs} ms exceeds maxQuoteAgeMs ${maxQuoteAgeMs} ms.`,
      );
    }
    if (ageMs < -60_000) {
      throw new Error(
        `Invalid quote timestamp: quotedAtMs is ${Math.abs(ageMs)} ms in the future.`,
      );
    }
  }
}

function formatLamportsAsSol(lamports: bigint): string {
  const whole = lamports / 1_000_000_000n;
  const frac = (lamports % 1_000_000_000n).toString().padStart(9, "0").slice(0, 6);
  return `${whole}.${frac}`;
}

export function computeTrmAndSolBudget(params: {
  estimate: EstimateResponse;
  hops: number;
  destinationCount: number;
  estimatedDurationHours?: number;
  policy: GuardPolicy;
}): TrmBudgetBreakdown {
  const { estimate, hops, destinationCount, estimatedDurationHours = 0.5, policy } = params;
  if (!Number.isInteger(hops) || hops < policy.minHops || hops > policy.maxHops) {
    throw new Error(`hops ${hops} must be an integer between ${policy.minHops} and ${policy.maxHops}.`);
  }
  if (!Number.isInteger(destinationCount) || destinationCount < 1 || destinationCount > policy.maxDestinations) {
    throw new Error(`destinationCount ${destinationCount} must be an integer between 1 and ${policy.maxDestinations}.`);
  }
  if (!Number.isFinite(estimatedDurationHours) || estimatedDurationHours < 0) {
    throw new Error(`estimatedDurationHours must be a non-negative finite number, got ${estimatedDurationHours}.`);
  }
  if (!Number.isFinite(estimate.percentFeeBps) || estimate.percentFeeBps < 0) {
    throw new Error(`Quoted protocol fee ${estimate.percentFeeBps} bps must be a non-negative finite number.`);
  }
  if (
    !Number.isFinite(estimate.totalFlatFeeLamports) ||
    !Number.isInteger(estimate.totalFlatFeeLamports) ||
    estimate.totalFlatFeeLamports < 0
  ) {
    throw new Error(`Quoted totalFlatFeeLamports must be a non-negative integer, got ${estimate.totalFlatFeeLamports}.`);
  }
  if (!Number.isFinite(estimate.usdEquivalent) || estimate.usdEquivalent <= 0) {
    throw new Error(`Quoted usdEquivalent must be a positive finite number, got ${estimate.usdEquivalent}.`);
  }
  if (estimate.percentFeeBps > policy.maxFeeBps) {
    throw new Error(
      `Quoted protocol fee ${estimate.percentFeeBps} bps exceeds policy ceiling ${policy.maxFeeBps} bps.`,
    );
  }
  if (estimate.usdEquivalent > policy.maxAmountUsd) {
    throw new Error(
      `Quoted transfer size $${estimate.usdEquivalent.toFixed(2)} exceeds cap $${policy.maxAmountUsd}.`,
    );
  }

  // Screened wallets: sourceOwner + every intermediate hop + recipient/destination wallets
  const baseScreened = 1 + hops + destinationCount;
  const doubleScreenLikely = estimatedDurationHours > 6;
  const screenedWallets = doubleScreenLikely ? baseScreened + destinationCount : baseScreened;
  const trmScreeningLamportsBig = BigInt(screenedWallets) * BigInt(policy.trmFeeLamportsPerWallet);
  const totalSolLamportsBig =
    BigInt(estimate.totalFlatFeeLamports) + trmScreeningLamportsBig + BigInt(policy.txBaseFeeBufferLamports);
  if (totalSolLamportsBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error(`Computed SOL lamports budget overflows safe integer range: ${totalSolLamportsBig}`);
  }
  const trmScreeningLamports = Number(trmScreeningLamportsBig);
  const totalSolLamportsRequired = Number(totalSolLamportsBig);

  return {
    screenedWallets,
    doubleScreenLikely,
    trmScreeningLamports,
    flatFeeLamports: estimate.totalFlatFeeLamports,
    txBufferLamports: policy.txBaseFeeBufferLamports,
    totalSolLamportsRequired,
    totalSolRequired: formatLamportsAsSol(totalSolLamportsBig),
  };
}

export function verifyMultiHopperWebhook(
  rawPayload: string | Buffer,
  signatureHeader: string | undefined,
  secret: string,
): boolean {
  if (!signatureHeader || !secret) return false;
  const expected = crypto
    .createHmac("sha256", secret)
    .update(rawPayload)
    .digest("hex");
  const sigBuf = Buffer.from(signatureHeader.trim().toLowerCase(), "utf8");
  const expBuf = Buffer.from(expected.toLowerCase(), "utf8");
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
}
