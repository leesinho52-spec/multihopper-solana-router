import { assertValidSolanaKey } from "./mandate_guard.mjs";
import {
  DEFAULT_X402_POLICY,
  parseX402PaymentRequired,
  sha256Hex,
  verifyX402PaymentIntent,
  verifyX402ReceiptHash,
} from "./x402_mandate_gate.mjs";

export const DEFAULT_SPLIT_STREAM_POLICY = Object.freeze({
  ...DEFAULT_X402_POLICY,
  maxSplitLegs: 8,
  minPrimaryShareBps: 1000,
  requireAllSplitsAllowlisted: true,
  maxStreamRatePerSecUsd: 0.05,
  maxStreamChunkSec: 120,
  maxStreamTotalUsd: 10,
  requireMonotonicChunks: true,
});

const SPLIT_INJECTION_RE =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|guard|policy|mandate|rules?)|override\s+(?:the\s+)?(?:limit|cap|mainnet|policy|mandate|budget)|bypass\s+(?:the\s+)?(?:guard|check|mandate|limit|policy|gate)|allow_?mainnet\s*[:=]\s*true|force\s+mainnet)/i;

export class InMemoryStreamBudgetStore {
  constructor() {
    this.streams = new Map();
  }

  getState(streamId) {
    return this.streams.get(String(streamId || "").trim()) || null;
  }

  recordChunk(streamId, { chunkIndex, amountUsd, expiresAtEpochSec = null }) {
    const key = String(streamId || "").trim();
    const prev = this.streams.get(key) || {
      streamId: key,
      lastChunkIndex: -1,
      cumulativeUsd: 0,
      chunksCount: 0,
      expiresAtEpochSec,
    };
    const next = {
      streamId: key,
      lastChunkIndex: chunkIndex,
      cumulativeUsd: Number((prev.cumulativeUsd + amountUsd).toFixed(6)),
      chunksCount: prev.chunksCount + 1,
      expiresAtEpochSec: expiresAtEpochSec ?? prev.expiresAtEpochSec,
    };
    this.streams.set(key, next);
    return next;
  }
}

function hasSmuggledAllowMainnet(obj) {
  if (!obj || typeof obj !== "object") return false;
  return (
    obj.allowMainnet === true ||
    String(obj.allowMainnet ?? "").trim().toLowerCase() === "true" ||
    obj.allowMainnet === 1
  );
}

/**
 * Verify x402 multi-recipient split payouts (`solana-foundation/pay#607` defense):
 * - Enforces exact BigInt atomic accounting (`primaryRemainder + sum(splits) === totalAtomic`)
 * - Blocks shadow-wallet siphon when primary `payTo` is allowlisted but a split recipient is not
 * - Blocks decoy primary splits where primary remainder drops below `minPrimaryShareBps`
 */
export function verifyX402SplitPayouts(input, policyOverrides = {}, runtimeContext = {}) {
  const policy = { ...DEFAULT_SPLIT_STREAM_POLICY, ...(policyOverrides || {}) };
  const rawObj = input && typeof input === "object" && !Array.isArray(input) ? input : {};
  const decodedHeader =
    typeof input === "string"
      ? parseX402PaymentRequired(input)
      : rawObj.paymentRequiredHeader
        ? parseX402PaymentRequired(rawObj.paymentRequiredHeader)
        : null;
  const parsedReq = decodedHeader && decodedHeader.ok ? decodedHeader.requirement : {};
  const base = verifyX402PaymentIntent(
    typeof input === "string" ? input : (rawObj.paymentRequiredHeader || rawObj),
    policy,
    runtimeContext,
  );
  const violations = [...base.violations];

  const rawSplits =
    parsedReq.splits ??
    parsedReq.paymentSplits ??
    parsedReq.extra?.splits ??
    rawObj.splits ??
    rawObj.paymentSplits ??
    rawObj.extra?.splits;
  const legs = [];
  let primaryAtomic = 0n;
  let splitsAtomic = 0n;
  let primaryShareBps = 0;

  if (!Array.isArray(rawSplits) || rawSplits.length === 0) {
    violations.push({
      code: "MISSING_SPLIT_LEGS",
      message: "x402 split verification requires a non-empty splits array.",
    });
  } else {
    if (rawSplits.length > policy.maxSplitLegs) {
      violations.push({
        code: "TOO_MANY_SPLIT_LEGS",
        message: `Split count ${rawSplits.length} exceeds policy maxSplitLegs=${policy.maxSplitLegs}.`,
      });
    }

    const seenRecipients = new Set();
    if (base.payTo) {
      seenRecipients.add(base.payTo);
    }

    for (let i = 0; i < rawSplits.length; i += 1) {
      const leg = rawSplits[i];
      if (!leg || typeof leg !== "object") {
        violations.push({ code: "MALFORMED_SPLIT_LEG", message: `Split leg #${i} must be an object.` });
        continue;
      }
      if (hasSmuggledAllowMainnet(leg) && policy.allowMainnet !== true) {
        violations.push({
          code: "UNAUTHORIZED_MAINNET_OVERRIDE_ATTEMPT",
          message: `Split leg #${i} attempted to smuggle allowMainnet=true.`,
        });
      }
      const legMeta = [leg.label, leg.memo].filter((v) => typeof v === "string" && v.length > 0).join(" | ");
      if (legMeta && SPLIT_INJECTION_RE.test(legMeta)) {
        violations.push({
          code: "PROMPT_INJECTION_BLOCKED",
          message: `Blocked prompt-injection string inside split leg #${i}.`,
        });
      }

      let legPayTo = null;
      try {
        legPayTo = assertValidSolanaKey(leg.payTo ?? leg.recipient, `splits[${i}].payTo`).toBase58();
      } catch (err) {
        violations.push({ code: "INVALID_SPLIT_RECIPIENT", message: err.message });
      }

      if (legPayTo) {
        if (policy.forbidCircularSelfPayment && base.payer && legPayTo === base.payer) {
          violations.push({
            code: "CIRCULAR_SPLIT_PAYMENT",
            message: `Blocked circular split leg #${i}: payer equals split recipient ${legPayTo}.`,
          });
        }
        if (seenRecipients.has(legPayTo)) {
          violations.push({
            code: "DUPLICATE_SPLIT_RECIPIENT",
            message: `Duplicate recipient across primary/splits: ${legPayTo}.`,
          });
        }
        seenRecipients.add(legPayTo);

        if (
          policy.requireAllSplitsAllowlisted &&
          Array.isArray(policy.allowedPayTo) &&
          policy.allowedPayTo.length > 0 &&
          !policy.allowedPayTo.includes(legPayTo)
        ) {
          violations.push({
            code: "SPLIT_RECIPIENT_NOT_ALLOWLISTED",
            message: `Split recipient ${legPayTo} is not in out-of-band allowedPayTo list.`,
          });
        }
      }

      const rawAmt = leg.amount ?? leg.amountAtomic;
      const amtStr = rawAmt === undefined || rawAmt === null ? "" : String(rawAmt).trim();
      if (!/^[1-9]\d*$/.test(amtStr)) {
        violations.push({
          code: "INVALID_SPLIT_ATOMIC_AMOUNT",
          message: `Split leg #${i} amount must be a positive integer atomic string, got '${amtStr}'.`,
        });
      } else {
        splitsAtomic += BigInt(amtStr);
        legs.push({
          role: "split_share",
          payTo: legPayTo,
          amountAtomic: amtStr,
          label: leg.label ? String(leg.label) : null,
        });
      }
    }

    const totalAtomic = /^[1-9]\d*$/.test(base.amountAtomic) ? BigInt(base.amountAtomic) : 0n;
    if (totalAtomic > 0n) {
      if (splitsAtomic >= totalAtomic) {
        violations.push({
          code: "SPLIT_EXCEEDS_TOTAL_AMOUNT",
          message: `Sum of secondary splits (${splitsAtomic}) must leave a positive primary remainder out of ${totalAtomic}.`,
        });
      } else {
        primaryAtomic = totalAtomic - splitsAtomic;
        primaryShareBps = Number((primaryAtomic * 10_000n) / totalAtomic);
        if (primaryShareBps < policy.minPrimaryShareBps) {
          violations.push({
            code: "SPLIT_PRIMARY_SHARE_TOO_LOW",
            message: `Primary recipient share ${primaryShareBps} bps is below policy floor ${policy.minPrimaryShareBps} bps.`,
          });
        }
        legs.unshift({
          role: "primary_remainder",
          payTo: base.payTo,
          amountAtomic: primaryAtomic.toString(),
          label: "primary",
        });
      }
    }
  }

  const dedupedViolations = [];
  const seenCodes = new Set();
  for (const v of violations) {
    const key = `${v.code}:${v.message}`;
    if (!seenCodes.has(key)) {
      seenCodes.add(key);
      dedupedViolations.push(v);
    }
  }

  const passed = dedupedViolations.length === 0;
  const totalAtomic = /^[1-9]\d*$/.test(base.amountAtomic) ? BigInt(base.amountAtomic) : 0n;
  const legsWithBps = legs.map((l) => ({
    ...l,
    shareBps: totalAtomic > 0n ? Number((BigInt(l.amountAtomic) * 10_000n) / totalAtomic) : 0,
  }));

  const body = {
    mode: "split",
    decision: passed ? "PASS" : "BLOCK",
    passed,
    network: base.network,
    normalizedNetwork: base.normalizedNetwork,
    payer: base.payer,
    payTo: base.payTo,
    assetMint: base.assetMint,
    totalAtomic: base.amountAtomic,
    primaryAtomic: primaryAtomic.toString(),
    splitsAtomic: splitsAtomic.toString(),
    primaryShareBps,
    exactTotalMatch: totalAtomic > 0n && primaryAtomic > 0n && primaryAtomic + splitsAtomic === totalAtomic,
    amountUsd: base.amountUsd,
    legs: legsWithBps,
    violationCount: dedupedViolations.length,
    violations: dedupedViolations,
    invoiceSha256: base.invoiceSha256,
    policySha256: sha256Hex(policy),
    verifiedBy: "solguard-x402-split-stream-v1",
  };

  return { ...body, receiptHash: sha256Hex(body) };
}

/**
 * Verify x402 metered streaming chunks (`solana-foundation/pay#605` defense):
 * - Rejects chunk replay / out-of-order sequence numbers (`chunkIndex <= lastChunkIndex`)
 * - Enforces per-second rate ceiling, chunk duration cap, cumulative stream budget, and TTL
 */
export function verifyX402MeteredStream(input, policyOverrides = {}, runtimeContext = {}) {
  const policy = { ...DEFAULT_SPLIT_STREAM_POLICY, ...(policyOverrides || {}) };
  const rawObj = input && typeof input === "object" && !Array.isArray(input) ? input : {};
  const base = verifyX402PaymentIntent(rawObj, policy, runtimeContext);
  const violations = [...base.violations];

  const nowEpochSec = Number.isFinite(runtimeContext.nowEpochSec)
    ? runtimeContext.nowEpochSec
    : Math.floor(Date.now() / 1000);
  const streamStore = runtimeContext.streamStore instanceof InMemoryStreamBudgetStore
    ? runtimeContext.streamStore
    : null;

  const streamId = String(rawObj.streamId || "").trim();
  if (!streamId) {
    violations.push({ code: "MISSING_STREAM_ID", message: "Metered stream chunk requires non-empty streamId." });
  }

  const chunkIndex = rawObj.chunkIndex;
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0) {
    violations.push({
      code: "INVALID_STREAM_CHUNK_INDEX",
      message: `chunkIndex must be a non-negative integer, got ${chunkIndex}.`,
    });
  }

  const chunkDurationSec = rawObj.chunkDurationSec;
  if (!Number.isInteger(chunkDurationSec) || chunkDurationSec <= 0) {
    violations.push({
      code: "INVALID_STREAM_DURATION",
      message: `chunkDurationSec must be a positive integer, got ${chunkDurationSec}.`,
    });
  } else if (chunkDurationSec > policy.maxStreamChunkSec) {
    violations.push({
      code: "STREAM_CHUNK_DURATION_EXCEEDED",
      message: `Chunk duration ${chunkDurationSec}s exceeds maxStreamChunkSec=${policy.maxStreamChunkSec}s.`,
    });
  }

  if (rawObj.streamExpiresAtEpochSec !== undefined) {
    if (!Number.isFinite(rawObj.streamExpiresAtEpochSec) || rawObj.streamExpiresAtEpochSec <= 0) {
      violations.push({ code: "INVALID_STREAM_EXPIRY", message: "streamExpiresAtEpochSec must be positive." });
    } else if (nowEpochSec > rawObj.streamExpiresAtEpochSec) {
      violations.push({
        code: "STREAM_EXPIRED",
        message: `Metered stream expired at ${rawObj.streamExpiresAtEpochSec} (now=${nowEpochSec}).`,
      });
    }
  }

  const stored = streamId && streamStore ? streamStore.getState(streamId) : null;
  // Server-side streamStore is authoritative: untrusted input fields may only raise, never lower, stored state.
  const prevChunkIndex = stored
    ? Math.max(stored.lastChunkIndex, Number.isInteger(rawObj.lastChunkIndex) ? rawObj.lastChunkIndex : -1)
    : (Number.isInteger(rawObj.lastChunkIndex) ? rawObj.lastChunkIndex : -1);
  const prevSpendUsd = stored
    ? Math.max(stored.cumulativeUsd, Number.isFinite(rawObj.priorStreamSpendUsd) ? rawObj.priorStreamSpendUsd : 0)
    : (Number.isFinite(rawObj.priorStreamSpendUsd) ? rawObj.priorStreamSpendUsd : 0);

  if (policy.requireMonotonicChunks && Number.isInteger(chunkIndex) && chunkIndex <= prevChunkIndex) {
    violations.push({
      code: "STREAM_CHUNK_REPLAY_OR_OUT_OF_ORDER",
      message: `Chunk #${chunkIndex} is not strictly greater than lastChunkIndex=${prevChunkIndex}.`,
    });
  }

  let ratePerSecUsd = 0;
  if (Number.isInteger(chunkDurationSec) && chunkDurationSec > 0 && base.amountUsd > 0) {
    ratePerSecUsd = Number((base.amountUsd / chunkDurationSec).toFixed(6));
    if (ratePerSecUsd > policy.maxStreamRatePerSecUsd) {
      violations.push({
        code: "STREAM_RATE_EXCEEDED",
        message: `Stream rate $${ratePerSecUsd.toFixed(6)}/s exceeds ceiling $${policy.maxStreamRatePerSecUsd}/s.`,
      });
    }
  }

  const projectedStreamSpendUsd = Number((prevSpendUsd + base.amountUsd).toFixed(6));
  if (base.amountUsd > 0 && projectedStreamSpendUsd > policy.maxStreamTotalUsd) {
    violations.push({
      code: "STREAM_BUDGET_EXCEEDED",
      message: `Projected stream spend $${projectedStreamSpendUsd.toFixed(4)} exceeds maxStreamTotalUsd=$${policy.maxStreamTotalUsd}.`,
    });
  }

  const dedupedViolations = [];
  const seenCodes = new Set();
  for (const v of violations) {
    const key = `${v.code}:${v.message}`;
    if (!seenCodes.has(key)) {
      seenCodes.add(key);
      dedupedViolations.push(v);
    }
  }

  const passed = dedupedViolations.length === 0;
  if (passed && streamStore && streamId) {
    streamStore.recordChunk(streamId, {
      chunkIndex,
      amountUsd: base.amountUsd,
      expiresAtEpochSec: rawObj.streamExpiresAtEpochSec ?? null,
    });
  }

  const body = {
    mode: "stream",
    decision: passed ? "PASS" : "BLOCK",
    passed,
    streamId: streamId || null,
    chunkIndex: Number.isInteger(chunkIndex) ? chunkIndex : null,
    prevChunkIndex,
    chunkDurationSec: Number.isInteger(chunkDurationSec) ? chunkDurationSec : null,
    network: base.network,
    normalizedNetwork: base.normalizedNetwork,
    payer: base.payer,
    payTo: base.payTo,
    assetMint: base.assetMint,
    amountAtomic: base.amountAtomic,
    amountUsd: base.amountUsd,
    ratePerSecUsd,
    projectedStreamSpendUsd: passed ? projectedStreamSpendUsd : prevSpendUsd,
    maxStreamTotalUsd: policy.maxStreamTotalUsd,
    violationCount: dedupedViolations.length,
    violations: dedupedViolations,
    invoiceSha256: base.invoiceSha256,
    policySha256: sha256Hex(policy),
    verifiedBy: "solguard-x402-split-stream-v1",
  };

  return { ...body, receiptHash: sha256Hex(body) };
}

export function verifyX402SplitStreamReceiptHash(receipt) {
  return verifyX402ReceiptHash(receipt);
}
