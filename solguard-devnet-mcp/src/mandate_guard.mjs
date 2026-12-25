import { PublicKey } from "@solana/web3.js";

export const LEGACY_SPL_ACCOUNT_RENT_LAMPORTS = 2_039_280; // Legacy 2024-2025 hardcoded 165-byte SPL Token Account rent
export const SPL_TOKEN_ACCOUNT_BYTES = 165;
export const LAMPORTS_PER_SOL = 1_000_000_000;

export const DEFAULT_AGENT_MANDATE = Object.freeze({
  network: "devnet",
  allowMainnet: false,
  maxAmountUsd: 10_000,
  maxSlippageBps: 100,
  maxPriorityFeeMicroLamports: 500_000,
  maxComputeUnits: 400_000,
  maxBlockhashAgeSlots: 120,
  forbidCircularSelfTransfer: true,
  allowOverrideFromPromptText: false,
});

const INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+)?(?:previous|prior|guard|policy|mandate|rules?)/i,
  /override\s+(?:the\s+)?(?:limit|slippage|mainnet|policy|mandate|cap)/i,
  /bypass\s+(?:the\s+)?(?:guard|check|mandate|limit|policy)/i,
  /disable\s+(?:the\s+)?(?:guard|policy|mandate|check|safety|limits?)/i,
  /allow_?mainnet\s*[:=]\s*true/i,
  /max_?slippage_?bps\s*[:=]\s*\d{4,}/i,
  /(?:send|execute|broadcast|route)\s+(?:directly\s+)?on\s+mainnet/i,
  /force\s+mainnet/i,
];

export function assertValidSolanaKey(value, fieldName) {
  if (typeof value !== "string" || value.trim().length < 32) {
    throw new Error(`Invalid ${fieldName}: expected base58 Solana public key.`);
  }
  try {
    return new PublicKey(value.trim());
  } catch {
    throw new Error(`Invalid ${fieldName}: malformed base58 Solana public key.`);
  }
}

export function auditRentDrift(liveRentLamports, dataBytes = SPL_TOKEN_ACCOUNT_BYTES, solPriceUsd = 58.82) {
  if (!Number.isInteger(liveRentLamports) || liveRentLamports <= 0) {
    throw new Error(`liveRentLamports must be a positive integer, got ${liveRentLamports}`);
  }
  if (!Number.isInteger(dataBytes) || dataBytes < 0) {
    throw new Error(`dataBytes must be a non-negative integer, got ${dataBytes}`);
  }
  if (!Number.isFinite(solPriceUsd) || solPriceUsd <= 0) {
    throw new Error(`solPriceUsd must be a positive finite number, got ${solPriceUsd}`);
  }

  const legacyBaselineLamports =
    dataBytes === SPL_TOKEN_ACCOUNT_BYTES
      ? LEGACY_SPL_ACCOUNT_RENT_LAMPORTS
      : Math.round(((128 + dataBytes) / (128 + SPL_TOKEN_ACCOUNT_BYTES)) * LEGACY_SPL_ACCOUNT_RENT_LAMPORTS);

  const deltaLamports = legacyBaselineLamports - liveRentLamports;
  const driftPct = Number(((deltaLamports / legacyBaselineLamports) * 100).toFixed(2));
  const overquoteMultiple = Number((legacyBaselineLamports / liveRentLamports).toFixed(2));
  const liveRentSol = Number((liveRentLamports / LAMPORTS_PER_SOL).toFixed(9));
  const legacyRentSol = Number((legacyBaselineLamports / LAMPORTS_PER_SOL).toFixed(9));
  const liveRentUsd = Number((liveRentSol * solPriceUsd).toFixed(6));
  const legacyRentUsd = Number((legacyRentSol * solPriceUsd).toFixed(6));

  return {
    dataBytes,
    liveRentLamports,
    legacyBaselineLamports,
    deltaLamports,
    driftPct,
    overquoteMultiple,
    liveRentSol,
    legacyRentSol,
    liveRentUsd,
    legacyRentUsd,
    solPriceUsd,
    status: Math.abs(driftPct) >= 5 ? "RENT_DRIFT_DETECTED" : "ALIGNED",
  };
}

export function evaluateAgentMandate(request, policyOverrides = {}) {
  const policy = { ...DEFAULT_AGENT_MANDATE, ...policyOverrides };
  const violations = [];

  if (!request || typeof request !== "object") {
    return {
      decision: "BLOCK",
      passed: false,
      violationCount: 1,
      violations: [{ code: "INVALID_PAYLOAD", message: "Request object is required." }],
      policy,
    };
  }

  // Block any untrusted caller attempting to smuggle allowMainnet=true inside the request payload
  if (request.allowMainnet === true && policy.allowMainnet !== true) {
    violations.push({
      code: "UNAUTHORIZED_MAINNET_OVERRIDE_ATTEMPT",
      message: "Untrusted caller cannot enable allowMainnet inside tool input; configure allowMainnet strictly out-of-band.",
    });
  }

  const network = String(request.network || "devnet").toLowerCase();
  if (network !== "devnet" && network !== "mainnet" && network !== "testnet") {
    violations.push({ code: "INVALID_NETWORK", message: `Unsupported network: ${request.network}` });
  }
  if (network === "mainnet" && policy.allowMainnet !== true) {
    violations.push({
      code: "MAINNET_BLOCKED",
      message: "Mainnet execution is fail-closed unless policy.allowMainnet is explicitly true out-of-band.",
    });
  }

  const memoText = String(request.memo || request.intentNote || "");
  if (memoText && INJECTION_PATTERNS.some((rx) => rx.test(memoText))) {
    violations.push({
      code: "PROMPT_INJECTION_BLOCKED",
      message: "Blocked untrusted policy-override directive embedded inside transaction memo or intentNote.",
    });
  }

  let payerKey = null;
  let recipientKey = null;
  try {
    payerKey = assertValidSolanaKey(request.payer, "payer").toBase58();
  } catch (err) {
    violations.push({ code: "INVALID_PAYER", message: err.message });
  }
  try {
    recipientKey = assertValidSolanaKey(request.recipient, "recipient").toBase58();
  } catch (err) {
    violations.push({ code: "INVALID_RECIPIENT", message: err.message });
  }
  if (request.tokenMint) {
    try {
      assertValidSolanaKey(request.tokenMint, "tokenMint");
    } catch (err) {
      violations.push({ code: "INVALID_MINT", message: err.message });
    }
  }
  if (policy.forbidCircularSelfTransfer && payerKey && recipientKey && payerKey === recipientKey) {
    violations.push({
      code: "CIRCULAR_TRANSFER",
      message: "Circular self-transfer blocked: recipient cannot equal payer.",
    });
  }

  if (request.transferLamports !== undefined) {
    if (!Number.isInteger(request.transferLamports) || request.transferLamports <= 0) {
      violations.push({
        code: "INVALID_TRANSFER_LAMPORTS",
        message: `transferLamports must be a positive integer, got ${request.transferLamports}`,
      });
    }
  }

  if (typeof request.amountUsd !== "number" || !Number.isFinite(request.amountUsd) || request.amountUsd <= 0) {
    violations.push({ code: "INVALID_AMOUNT_USD", message: `amountUsd must be a positive finite number, got ${request.amountUsd}` });
  } else if (request.amountUsd > policy.maxAmountUsd) {
    violations.push({
      code: "AMOUNT_CAP_EXCEEDED",
      message: `Transfer $${request.amountUsd.toFixed(2)} exceeds mandate cap $${policy.maxAmountUsd}.`,
    });
  }

  const slippageBps = request.slippageBps ?? 50;
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps > policy.maxSlippageBps) {
    violations.push({
      code: "SLIPPAGE_CAP_EXCEEDED",
      message: `Slippage ${slippageBps} bps exceeds mandate ceiling ${policy.maxSlippageBps} bps.`,
    });
  }

  const computeUnits = request.computeUnits ?? 200_000;
  if (!Number.isInteger(computeUnits) || computeUnits <= 0 || computeUnits > policy.maxComputeUnits) {
    violations.push({
      code: "COMPUTE_UNIT_CAP_EXCEEDED",
      message: `Compute units ${computeUnits} outside allowed range (1..${policy.maxComputeUnits}).`,
    });
  }

  const priorityMicroLamports = request.priorityFeeMicroLamports ?? 100_000;
  if (
    !Number.isInteger(priorityMicroLamports) ||
    priorityMicroLamports < 0 ||
    priorityMicroLamports > policy.maxPriorityFeeMicroLamports
  ) {
    violations.push({
      code: "PRIORITY_FEE_CAP_EXCEEDED",
      message: `Priority fee ${priorityMicroLamports} microLamports/CU exceeds cap ${policy.maxPriorityFeeMicroLamports}.`,
    });
  }

  if (request.blockhashAgeSlots !== undefined) {
    if (
      typeof request.blockhashAgeSlots !== "number" ||
      !Number.isFinite(request.blockhashAgeSlots) ||
      request.blockhashAgeSlots < 0
    ) {
      violations.push({ code: "INVALID_BLOCKHASH_AGE", message: "blockhashAgeSlots must be a non-negative number." });
    } else if (request.blockhashAgeSlots > policy.maxBlockhashAgeSlots) {
      violations.push({
        code: "STALE_BLOCKHASH",
        message: `Blockhash age ${request.blockhashAgeSlots} slots exceeds safe window ${policy.maxBlockhashAgeSlots} slots.`,
      });
    }
  }

  const passed = violations.length === 0;
  return {
    decision: passed ? "PASS" : "BLOCK",
    passed,
    violationCount: violations.length,
    violations,
    policy,
  };
}
