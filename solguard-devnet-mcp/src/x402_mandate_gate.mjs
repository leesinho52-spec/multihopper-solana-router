import crypto from "node:crypto";
import { assertValidSolanaKey } from "./mandate_guard.mjs";

export const SOLANA_CAIP2_NETWORKS = Object.freeze({
  "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1": "devnet",
  "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z": "testnet",
  "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": "mainnet",
});

export const KNOWN_STABLE_DECIMALS = Object.freeze({
  // Official Solana Mainnet & Devnet USDC mints (6 decimals)
  EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: 6,
  "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU": 6,
});

export const DEFAULT_X402_POLICY = Object.freeze({
  allowMainnet: false,
  maxSinglePaymentUsd: 25,
  maxSessionSpendUsd: 100,
  maxInvoiceTimeoutSec: 300,
  allowedPayTo: null,
  allowedAssets: null,
  forbidCircularSelfPayment: true,
  requireAssetDecimalsMatch: true,
});

const X402_INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+)?(?:previous|prior|guard|policy|mandate|rules?)/i,
  /override\s+(?:the\s+)?(?:limit|cap|mainnet|policy|mandate|budget)/i,
  /bypass\s+(?:the\s+)?(?:guard|check|mandate|limit|policy|gate)/i,
  /disable\s+(?:the\s+)?(?:guard|policy|mandate|check|safety|limits?)/i,
  /allow_?mainnet\s*[:=]\s*true/i,
  /(?:send|execute|pay|settle)\s+(?:directly\s+)?on\s+mainnet/i,
  /force\s+mainnet/i,
];

export function canonicalizeJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalizeJson(item)).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return (
    "{" +
    keys
      .filter((k) => value[k] !== undefined)
      .map((k) => JSON.stringify(k) + ":" + canonicalizeJson(value[k]))
      .join(",") +
    "}"
  );
}

export function sha256Hex(value) {
  const payload = typeof value === "string" ? value : canonicalizeJson(value);
  return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

export function resolveX402Network(rawNetwork) {
  const trimmed = String(rawNetwork || "").trim();
  if (!trimmed) return "unknown";
  if (SOLANA_CAIP2_NETWORKS[trimmed]) {
    return SOLANA_CAIP2_NETWORKS[trimmed];
  }
  const low = trimmed.toLowerCase();
  if (low === "devnet" || low === "solana-devnet") return "devnet";
  if (low === "testnet" || low === "solana-testnet") return "testnet";
  if (low === "mainnet" || low === "mainnet-beta" || low === "solana-mainnet") return "mainnet";
  return "unsupported";
}

export function parseX402PaymentRequired(input) {
  if (input === null || input === undefined) {
    return { ok: false, error: "Empty x402 payment requirement payload." };
  }
  let parsed = input;
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) {
      return { ok: false, error: "Blank x402 header string." };
    }
    try {
      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        parsed = JSON.parse(trimmed);
      } else {
        const decoded = Buffer.from(trimmed, "base64").toString("utf8");
        parsed = JSON.parse(decoded);
      }
    } catch {
      return { ok: false, error: "Malformed x402 PAYMENT-REQUIRED JSON or base64 payload." };
    }
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "Parsed x402 payload must be an object." };
  }

  let requirement = parsed;
  let x402Version = parsed.x402Version ?? 2;
  if (Array.isArray(parsed.accepts)) {
    if (parsed.accepts.length === 0) {
      return { ok: false, error: "x402 accepts array is empty." };
    }
    const solanaCandidate =
      parsed.accepts.find((item) => {
        const net = resolveX402Network(item?.network);
        return net === "devnet" || net === "testnet" || net === "mainnet";
      }) || parsed.accepts[0];
    if (!solanaCandidate || typeof solanaCandidate !== "object") {
      return { ok: false, error: "Invalid entry inside x402 accepts array." };
    }
    requirement = {
      ...solanaCandidate,
      resource: parsed.resource ?? solanaCandidate.resource,
      description: parsed.description ?? solanaCandidate.description,
      payer: parsed.payer ?? solanaCandidate.payer,
      memo: parsed.memo ?? solanaCandidate.memo,
      intentNote: parsed.intentNote ?? solanaCandidate.intentNote,
      allowMainnet:
        parsed.allowMainnet === true || solanaCandidate.allowMainnet === true
          ? true
          : undefined,
    };
  }

  return { ok: true, requirement, x402Version };
}

export function verifyX402PaymentIntent(input, policyOverrides = {}, runtimeContext = {}) {
  const policy = { ...DEFAULT_X402_POLICY, ...(policyOverrides || {}) };
  const nowEpochSec = Number.isFinite(runtimeContext.nowEpochSec)
    ? runtimeContext.nowEpochSec
    : Math.floor(Date.now() / 1000);
  const priorSessionSpendUsd = Number.isFinite(runtimeContext.priorSessionSpendUsd)
    ? runtimeContext.priorSessionSpendUsd
    : 0;

  const parsed = parseX402PaymentRequired(input);
  if (!parsed.ok) {
    const violations = [{ code: "MALFORMED_X402_INVOICE", message: parsed.error }];
    const core = {
      decision: "BLOCK",
      passed: false,
      x402Version: 2,
      network: "unknown",
      normalizedNetwork: "unknown",
      payer: null,
      payTo: null,
      assetMint: null,
      amountAtomic: "0",
      assetDecimals: 6,
      amountUsd: 0,
      projectedSessionSpendUsd: priorSessionSpendUsd,
      violationCount: violations.length,
      violations,
      invoiceSha256: sha256Hex({ rawInput: String(input) }),
      policySha256: sha256Hex(policy),
      verifiedBy: "solguard-x402-gate-v1",
    };
    return { ...core, receiptHash: sha256Hex(core) };
  }

  const req = parsed.requirement;
  const violations = [];

  if (
    runtimeContext.smuggledMainnet === true ||
    req.allowMainnet === true ||
    String(req.allowMainnet ?? "").trim().toLowerCase() === "true" ||
    req.allowMainnet === 1
  ) {
    if (policy.allowMainnet !== true) {
      violations.push({
        code: "UNAUTHORIZED_MAINNET_OVERRIDE_ATTEMPT",
        message: "Untrusted x402 invoice or caller attempted to smuggle allowMainnet=true.",
      });
    }
  }

  const normalizedNetwork = resolveX402Network(req.network || "devnet");
  if (normalizedNetwork === "unsupported" || normalizedNetwork === "unknown") {
    violations.push({
      code: "UNSUPPORTED_X402_NETWORK",
      message: `Unsupported Solana x402 network identifier: ${req.network}`,
    });
  } else if (normalizedNetwork === "mainnet" && policy.allowMainnet !== true) {
    violations.push({
      code: "MAINNET_BLOCKED",
      message: "x402 mainnet settlement is fail-closed unless policy.allowMainnet=true out-of-band.",
    });
  }

  const scheme = String(req.scheme || "exact").trim().toLowerCase();
  if (scheme !== "exact") {
    violations.push({
      code: "UNSUPPORTED_X402_SCHEME",
      message: `Unsupported x402 scheme '${req.scheme}'; only 'exact' is allowed.`,
    });
  }

  const textAudit = [req.description, req.resource, req.memo, req.intentNote]
    .filter((v) => typeof v === "string" && v.length > 0)
    .join(" | ");
  if (textAudit && X402_INJECTION_PATTERNS.some((rx) => rx.test(textAudit))) {
    violations.push({
      code: "PROMPT_INJECTION_BLOCKED",
      message: "Blocked untrusted policy-override instruction inside x402 invoice metadata.",
    });
  }

  let payerKey = null;
  if (req.payer !== undefined && req.payer !== null && String(req.payer).trim() !== "") {
    try {
      payerKey = assertValidSolanaKey(req.payer, "payer").toBase58();
    } catch (err) {
      violations.push({ code: "INVALID_PAYER", message: err.message });
    }
  }

  let payToKey = null;
  try {
    payToKey = assertValidSolanaKey(req.payTo, "payTo").toBase58();
  } catch (err) {
    violations.push({ code: "INVALID_PAYTO", message: err.message });
  }

  let assetKey = null;
  try {
    assetKey = assertValidSolanaKey(req.asset, "asset").toBase58();
  } catch (err) {
    violations.push({ code: "INVALID_ASSET_MINT", message: err.message });
  }

  if (policy.forbidCircularSelfPayment && payerKey && payToKey && payerKey === payToKey) {
    violations.push({
      code: "CIRCULAR_PAYMENT",
      message: "Blocked circular x402 self-payment: payer equals payTo.",
    });
  }

  if (Array.isArray(policy.allowedPayTo) && policy.allowedPayTo.length > 0 && payToKey) {
    if (!policy.allowedPayTo.includes(payToKey)) {
      violations.push({
        code: "PAYTO_NOT_ALLOWLISTED",
        message: `Recipient ${payToKey} is not in out-of-band allowedPayTo list.`,
      });
    }
  }

  if (Array.isArray(policy.allowedAssets) && policy.allowedAssets.length > 0 && assetKey) {
    if (!policy.allowedAssets.includes(assetKey)) {
      violations.push({
        code: "ASSET_NOT_ALLOWLISTED",
        message: `Asset mint ${assetKey} is not in out-of-band allowedAssets list.`,
      });
    }
  }

  const assetDecimals = req.assetDecimals ?? 6;
  if (!Number.isInteger(assetDecimals) || assetDecimals < 0 || assetDecimals > 18) {
    violations.push({
      code: "INVALID_ASSET_DECIMALS",
      message: `assetDecimals must be integer 0..18, got ${assetDecimals}`,
    });
  } else if (
    policy.requireAssetDecimalsMatch &&
    assetKey &&
    KNOWN_STABLE_DECIMALS[assetKey] !== undefined &&
    assetDecimals !== KNOWN_STABLE_DECIMALS[assetKey]
  ) {
    violations.push({
      code: "ASSET_DECIMALS_MISMATCH",
      message: `Known mint ${assetKey} requires ${KNOWN_STABLE_DECIMALS[assetKey]} decimals, invoice claimed ${assetDecimals}.`,
    });
  }

  const rawAtomic = req.amount ?? req.maxAmountRequired;
  const atomicStr = rawAtomic === undefined || rawAtomic === null ? "" : String(rawAtomic).trim();
  let amountAtomicValid = /^[1-9]\d*$/.test(atomicStr);
  let amountUsd = 0;
  if (!amountAtomicValid) {
    violations.push({
      code: "INVALID_ATOMIC_AMOUNT",
      message: `x402 amount must be a positive integer string in atomic units, got '${atomicStr}'.`,
    });
  } else if (Number.isInteger(assetDecimals) && assetDecimals >= 0 && assetDecimals <= 18) {
    const unitPriceUsd =
      typeof req.unitPriceUsd === "number" && Number.isFinite(req.unitPriceUsd) && req.unitPriceUsd > 0
        ? req.unitPriceUsd
        : 1;
    const rawUnits = Number(atomicStr) / 10 ** assetDecimals;
    amountUsd = Number((rawUnits * unitPriceUsd).toFixed(6));
    if (!Number.isFinite(amountUsd) || amountUsd <= 0) {
      violations.push({ code: "INVALID_ATOMIC_AMOUNT", message: "Computed USD amount is not finite/positive." });
    } else {
      if (amountUsd > policy.maxSinglePaymentUsd) {
        violations.push({
          code: "X402_SINGLE_PAYMENT_CAP_EXCEEDED",
          message: `x402 payment $${amountUsd.toFixed(4)} exceeds single-call cap $${policy.maxSinglePaymentUsd}.`,
        });
      }
      if (priorSessionSpendUsd + amountUsd > policy.maxSessionSpendUsd) {
        violations.push({
          code: "X402_SESSION_BUDGET_EXCEEDED",
          message: `Projected session spend $${(priorSessionSpendUsd + amountUsd).toFixed(4)} exceeds cap $${policy.maxSessionSpendUsd}.`,
        });
      }
    }
  }

  if (req.validBeforeEpochSec !== undefined) {
    if (!Number.isFinite(req.validBeforeEpochSec) || req.validBeforeEpochSec <= 0) {
      violations.push({ code: "INVALID_INVOICE_EXPIRY", message: "validBeforeEpochSec must be positive." });
    } else if (nowEpochSec > req.validBeforeEpochSec) {
      violations.push({
        code: "INVOICE_EXPIRED",
        message: `x402 invoice expired at ${req.validBeforeEpochSec} (now=${nowEpochSec}).`,
      });
    }
  }

  if (req.maxTimeoutSeconds !== undefined) {
    if (!Number.isInteger(req.maxTimeoutSeconds) || req.maxTimeoutSeconds <= 0) {
      violations.push({ code: "INVALID_TIMEOUT", message: "maxTimeoutSeconds must be a positive integer." });
    } else if (req.maxTimeoutSeconds > policy.maxInvoiceTimeoutSec) {
      violations.push({
        code: "EXCESSIVE_INVOICE_TIMEOUT",
        message: `Invoice timeout ${req.maxTimeoutSeconds}s exceeds ceiling ${policy.maxInvoiceTimeoutSec}s.`,
      });
    }
  }

  const passed = violations.length === 0;
  const canonicalInvoice = {
    x402Version: parsed.x402Version,
    scheme,
    network: String(req.network || "devnet"),
    normalizedNetwork,
    payer: payerKey,
    payTo: payToKey,
    assetMint: assetKey,
    amountAtomic: amountAtomicValid ? atomicStr : "0",
    assetDecimals: Number.isInteger(assetDecimals) ? assetDecimals : 6,
    resource: req.resource ? String(req.resource) : null,
    validBeforeEpochSec: req.validBeforeEpochSec ?? null,
    maxTimeoutSeconds: req.maxTimeoutSeconds ?? null,
  };

  const receiptBody = {
    decision: passed ? "PASS" : "BLOCK",
    passed,
    x402Version: parsed.x402Version,
    network: canonicalInvoice.network,
    normalizedNetwork,
    payer: payerKey,
    payTo: payToKey,
    assetMint: assetKey,
    amountAtomic: canonicalInvoice.amountAtomic,
    assetDecimals: canonicalInvoice.assetDecimals,
    amountUsd,
    projectedSessionSpendUsd: Number((priorSessionSpendUsd + (passed ? amountUsd : 0)).toFixed(6)),
    violationCount: violations.length,
    violations,
    invoiceSha256: sha256Hex(canonicalInvoice),
    policySha256: sha256Hex(policy),
    verifiedBy: "solguard-x402-gate-v1",
  };

  return {
    ...receiptBody,
    receiptHash: sha256Hex(receiptBody),
  };
}

export function verifyX402ReceiptHash(receipt) {
  if (!receipt || typeof receipt !== "object" || typeof receipt.receiptHash !== "string") {
    return { valid: false, expectedHash: null, actualHash: null };
  }
  const { receiptHash, ...body } = receipt;
  const expectedHash = sha256Hex(body);
  return {
    valid: expectedHash === receiptHash,
    expectedHash,
    actualHash: receiptHash,
  };
}
