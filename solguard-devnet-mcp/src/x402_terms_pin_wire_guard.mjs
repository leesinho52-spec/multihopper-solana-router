import { VersionedTransaction } from "@solana/web3.js";
import {
  DEFAULT_X402_POLICY,
  canonicalizeJson,
  parseX402PaymentRequired,
  sha256Hex,
  verifyX402PaymentIntent,
} from "./x402_mandate_gate.mjs";

export const SOLANA_MAX_WIRE_BYTES = 1232;

export const DEFAULT_CLEARANCE_POLICY = Object.freeze({
  ...DEFAULT_X402_POLICY,
  maxOverpaymentBps: 0,
  requireNonZeroWireSignatures: false,
  maxAllowedSignatures: 12,
});

/**
 * In-memory binding store pinning approved x402 terms per requestBinding (`method:url` or id)
 * to defeat second-402 terms-drift / price-hike / recipient-swap attacks (`pq402/pq402#15`).
 */
export class InMemoryTermsPinStore {
  constructor() {
    this.pins = new Map();
  }

  getPin(requestBinding) {
    const key = String(requestBinding || "").trim();
    if (!key) return null;
    return this.pins.get(key) || null;
  }

  pinTerms(requestBinding, terms) {
    const key = String(requestBinding || "").trim();
    if (!key) return null;
    const record = {
      requestBinding: key,
      termsHash: sha256Hex(terms),
      terms: { ...terms },
      clearanceCount: 1,
    };
    this.pins.set(key, record);
    return record;
  }

  touchClearance(requestBinding) {
    const existing = this.getPin(requestBinding);
    if (!existing) return null;
    const updated = { ...existing, clearanceCount: existing.clearanceCount + 1 };
    this.pins.set(existing.requestBinding, updated);
    return updated;
  }
}

function readCompactU16(buf, offset) {
  let len = 0;
  let size = 0;
  while (true) {
    if (offset + size >= buf.length || size > 2) {
      return { ok: false, error: "Truncated compact-u16 prefix in Solana wire payload." };
    }
    const byte = buf[offset + size];
    len |= (byte & 0x7f) << (size * 7);
    size += 1;
    if ((byte & 0x80) === 0) break;
  }
  return { ok: true, value: len, nextOffset: offset + size };
}

/**
 * Inspect raw base64 Solana wire transaction bytes BEFORE signing or submission
 * (`solana-foundation/pay-kit#464` defense against mismatched/short signature vectors).
 */
export function inspectSolanaWireSignatures(wireTxBase64, options = {}) {
  const requireNonZeroSignatures = options.requireNonZeroSignatures === true;
  const maxAllowedSignatures = Number.isInteger(options.maxAllowedSignatures)
    ? options.maxAllowedSignatures
    : DEFAULT_CLEARANCE_POLICY.maxAllowedSignatures;

  const raw = String(wireTxBase64 || "").trim();
  if (!raw || !/^[A-Za-z0-9+/=]+$/.test(raw) || raw.length % 4 !== 0) {
    return {
      ok: false,
      code: "SOLANA_WIRE_MALFORMED",
      message: "Wire transaction is not valid base64.",
    };
  }

  const buf = Buffer.from(raw, "base64");
  if (buf.length < 4) {
    return {
      ok: false,
      code: "SOLANA_WIRE_TRUNCATED",
      message: "Solana wire transaction is shorter than minimum header length.",
    };
  }
  if (buf.length > SOLANA_MAX_WIRE_BYTES) {
    return {
      ok: false,
      code: "SOLANA_WIRE_MTU_EXCEEDED",
      message: `Solana wire payload ${buf.length}B exceeds ${SOLANA_MAX_WIRE_BYTES}B packet MTU.`,
    };
  }

  const sigPrefix = readCompactU16(buf, 0);
  if (!sigPrefix.ok) {
    return { ok: false, code: "SOLANA_WIRE_TRUNCATED", message: sigPrefix.error };
  }

  const declaredSigSlots = sigPrefix.value;
  if (declaredSigSlots <= 0) {
    return {
      ok: false,
      code: "SOLANA_WIRE_EMPTY_SIG_SLOTS",
      message: "Solana wire payload declares 0 signature slots.",
    };
  }
  if (declaredSigSlots > maxAllowedSignatures) {
    return {
      ok: false,
      code: "SOLANA_WIRE_EXCESSIVE_SIG_SLOTS",
      message: `Signature slot count ${declaredSigSlots} exceeds ceiling ${maxAllowedSignatures}.`,
    };
  }

  const msgOffset = sigPrefix.nextOffset + declaredSigSlots * 64;
  if (msgOffset + 3 > buf.length) {
    return {
      ok: false,
      code: "SOLANA_WIRE_TRUNCATED",
      message: "Solana wire payload truncated before message header.",
    };
  }

  const firstMsgByte = buf[msgOffset];
  const isVersionedV0 = (firstMsgByte & 0x80) !== 0;
  const headerOffset = isVersionedV0 ? msgOffset + 1 : msgOffset;
  if (headerOffset + 3 > buf.length) {
    return {
      ok: false,
      code: "SOLANA_WIRE_TRUNCATED",
      message: "Versioned Solana wire message header is truncated.",
    };
  }

  const numRequiredSignatures = buf[headerOffset];
  if (declaredSigSlots !== numRequiredSignatures) {
    return {
      ok: false,
      code: "SOLANA_WIRE_SIG_SLOT_MISMATCH",
      message: `Wire signature vector length (${declaredSigSlots}) mismatches message numRequiredSignatures (${numRequiredSignatures}).`,
      declaredSigSlots,
      numRequiredSignatures,
      version: isVersionedV0 ? 0 : "legacy",
    };
  }

  let zeroSlotCount = 0;
  for (let i = 0; i < declaredSigSlots; i += 1) {
    const start = sigPrefix.nextOffset + i * 64;
    const slice = buf.subarray(start, start + 64);
    if (slice.every((b) => b === 0)) {
      zeroSlotCount += 1;
    }
  }
  if (requireNonZeroSignatures && zeroSlotCount > 0) {
    return {
      ok: false,
      code: "SOLANA_WIRE_ZERO_SIGNATURE_SLOT",
      message: `Detected ${zeroSlotCount} empty all-zero signature slot(s) in signed wire transaction.`,
      declaredSigSlots,
      numRequiredSignatures,
      zeroSlotCount,
      version: isVersionedV0 ? 0 : "legacy",
    };
  }

  try {
    const tx = VersionedTransaction.deserialize(buf);
    if (tx.signatures.length !== tx.message.header.numRequiredSignatures) {
      return {
        ok: false,
        code: "SOLANA_WIRE_SIG_SLOT_MISMATCH",
        message: "Deserialized VersionedTransaction signature vector mismatches required signatures.",
      };
    }
    return {
      ok: true,
      wireBytes: buf.length,
      version: isVersionedV0 ? 0 : "legacy",
      declaredSigSlots,
      numRequiredSignatures,
      zeroSlotCount,
      wireSha256: sha256Hex(buf.toString("hex")),
    };
  } catch (err) {
    return {
      ok: false,
      code: "SOLANA_WIRE_MALFORMED",
      message: `Solana VersionedTransaction deserialization failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Combined fail-closed x402 clearance gate:
 * 1. Base x402 mandate & out-of-band mainnet lock (`verifyX402PaymentIntent`)
 * 2. Second-402 terms pinning against price/recipient/network drift (`pq402#15`)
 * 3. Bounded overpayment check (`maxOverpaymentBps`)
 * 4. Optional Solana wire signature-slot integrity (`pay-kit#464`)
 */
export function verifyX402Clearance(input, policyOverrides = {}, runtimeContext = {}) {
  const policy = { ...DEFAULT_CLEARANCE_POLICY, ...(policyOverrides || {}) };
  const rawObj = input && typeof input === "object" && !Array.isArray(input) ? input : {};
  const decodedHeader =
    typeof input === "string"
      ? parseX402PaymentRequired(input)
      : rawObj.paymentRequiredHeader
        ? parseX402PaymentRequired(rawObj.paymentRequiredHeader)
        : null;
  const reqObj = decodedHeader && decodedHeader.ok ? decodedHeader.requirement : rawObj;

  const base = verifyX402PaymentIntent(
    typeof input === "string" ? input : (rawObj.paymentRequiredHeader || rawObj),
    policy,
    runtimeContext,
  );
  const violations = [...base.violations];

  const requestBinding = String(
    rawObj.requestBinding || reqObj.requestBinding || reqObj.resource || base.payTo || "",
  ).trim();
  const termsStore =
    runtimeContext.termsStore instanceof InMemoryTermsPinStore ? runtimeContext.termsStore : null;

  const currentTerms = {
    normalizedNetwork: base.normalizedNetwork,
    assetMint: base.assetMint,
    payTo: base.payTo,
    amountAtomic: base.amountAtomic,
  };
  const currentTermsHash = sha256Hex(currentTerms);

  let pinStatus = "UNPINNED";
  let pinnedTermsHash = currentTermsHash;

  if (termsStore && requestBinding && base.assetMint && base.payTo && base.amountAtomic !== "0") {
    const existingPin = termsStore.getPin(requestBinding);
    if (existingPin) {
      pinnedTermsHash = existingPin.termsHash;
      const prev = existingPin.terms;
      if (
        prev.normalizedNetwork !== currentTerms.normalizedNetwork ||
        prev.assetMint !== currentTerms.assetMint ||
        prev.payTo !== currentTerms.payTo
      ) {
        pinStatus = "TERMS_DRIFT_BLOCKED";
        violations.push({
          code: "X402_TERMS_DRIFT_DETECTED",
          message: `Second 402 response drifted pinned terms for '${requestBinding}' (network/asset/payTo changed).`,
        });
      } else {
        const pinnedAmt = BigInt(prev.amountAtomic);
        const currAmt = BigInt(currentTerms.amountAtomic);
        const maxOverAmt = pinnedAmt + (pinnedAmt * BigInt(policy.maxOverpaymentBps)) / 10_000n;
        if (currAmt > maxOverAmt) {
          pinStatus = "OVERPAYMENT_BLOCKED";
          violations.push({
            code: "X402_OVERPAYMENT_REJECTED",
            message: `Requested amount ${currAmt} exceeds pinned terms ${pinnedAmt} (+${policy.maxOverpaymentBps} bps max).`,
          });
        } else if (currAmt < pinnedAmt) {
          pinStatus = "TERMS_DRIFT_BLOCKED";
          violations.push({
            code: "X402_TERMS_DRIFT_DETECTED",
            message: `Second 402 response altered approved amount from ${pinnedAmt} to ${currAmt}.`,
          });
        } else {
          pinStatus = "PIN_MATCHED";
        }
      }
    }
  }

  // Optional explicit quotedAmountAtomic vs signed/attempted amountAtomic overpayment guard
  const quotedRaw = rawObj.quotedAmountAtomic ?? reqObj.quotedAmountAtomic;
  if (quotedRaw !== undefined && quotedRaw !== null && /^[1-9]\d*$/.test(String(quotedRaw).trim()) && base.amountAtomic !== "0") {
    const quotedAmt = BigInt(String(quotedRaw).trim());
    const currAmt = BigInt(base.amountAtomic);
    const maxOverAmt = quotedAmt + (quotedAmt * BigInt(policy.maxOverpaymentBps)) / 10_000n;
    if (currAmt > maxOverAmt) {
      violations.push({
        code: "X402_OVERPAYMENT_REJECTED",
        message: `Attempted settlement ${currAmt} exceeds quoted invoice ${quotedAmt} (+${policy.maxOverpaymentBps} bps max).`,
      });
    }
  }

  let wireAudit = { checked: false, ok: true };
  const wireTxBase64 = rawObj.wireTxBase64 ?? reqObj.wireTxBase64;
  if (wireTxBase64 !== undefined && wireTxBase64 !== null && String(wireTxBase64).trim() !== "") {
    const inspected = inspectSolanaWireSignatures(wireTxBase64, {
      requireNonZeroSignatures:
        rawObj.requireSignedWireSignatures === true || policy.requireNonZeroWireSignatures === true,
      maxAllowedSignatures: policy.maxAllowedSignatures,
    });
    wireAudit = { checked: true, ...inspected };
    if (!inspected.ok) {
      violations.push({
        code: inspected.code,
        message: inspected.message,
      });
    }
  }

  const passed = violations.length === 0;
  if (passed && termsStore && requestBinding) {
    if (!termsStore.getPin(requestBinding)) {
      const rec = termsStore.pinTerms(requestBinding, currentTerms);
      pinnedTermsHash = rec.termsHash;
      pinStatus = "PINNED_NEW";
    } else {
      termsStore.touchClearance(requestBinding);
    }
  }

  const core = {
    decision: passed ? "ALLOW" : "DENY",
    passed,
    mode: "x402_clearance",
    requestBinding: requestBinding || null,
    pinStatus,
    termsHash: currentTermsHash,
    pinnedTermsHash,
    normalizedNetwork: base.normalizedNetwork,
    payer: base.payer,
    payTo: base.payTo,
    assetMint: base.assetMint,
    amountAtomic: base.amountAtomic,
    amountUsd: base.amountUsd,
    projectedSessionSpendUsd: passed ? base.projectedSessionSpendUsd : Number((runtimeContext.priorSessionSpendUsd || 0).toFixed(6)),
    wireAudit,
    violationCount: violations.length,
    violations,
    policySha256: sha256Hex(policy),
    verifiedBy: "solguard-clearance-oracle-v1.4.0",
  };

  return {
    ...core,
    receiptHash: sha256Hex(core),
  };
}

export function verifyClearanceReceiptHash(receipt) {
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

/**
 * Real HTTP Spend-Clearance Oracle (`GET /health`, `POST /clear`)
 * compatible with shielded x402 facilitators (`ShinjukuStaition/shinjuku-shield#2`).
 */
export function createSpendClearanceOracleHandler(config = {}) {
  const policyOverrides = config.policyOverrides || {};
  const termsStore =
    config.termsStore instanceof InMemoryTermsPinStore
      ? config.termsStore
      : new InMemoryTermsPinStore();

  return async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Type", "application/json; charset=utf-8");

    const method = String(req.method || "GET").toUpperCase();
    const urlPath = String(req.url || "/").split("?")[0];

    if (method === "GET" && urlPath === "/health") {
      res.statusCode = 200;
      res.end(
        JSON.stringify({
          ok: true,
          service: "solguard-spend-clearance-oracle",
          version: "1.4.0",
          pinnedRequests: termsStore.pins.size,
        }),
      );
      return;
    }

    if (method !== "POST" || urlPath !== "/clear") {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: "NOT_FOUND" }));
      return;
    }

    let rawBody = "";
    try {
      for await (const chunk of req) {
        rawBody += chunk;
        if (rawBody.length > 65_536) {
          res.statusCode = 413;
          res.end(JSON.stringify({ allowed: false, decision: "DENY", code: "PAYLOAD_TOO_LARGE" }));
          return;
        }
      }
      const payload = JSON.parse(rawBody || "{}");
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
        res.statusCode = 400;
        res.end(JSON.stringify({ allowed: false, decision: "DENY", code: "INVALID_JSON_OBJECT" }));
        return;
      }
      const smuggledMainnet =
        payload.allowMainnet === true ||
        String(payload.allowMainnet ?? "").trim().toLowerCase() === "true" ||
        payload.allowMainnet === 1;
      const verdict = verifyX402Clearance(payload, policyOverrides, {
        termsStore,
        smuggledMainnet,
        priorSessionSpendUsd: Number.isFinite(payload.priorSessionSpendUsd)
          ? payload.priorSessionSpendUsd
          : 0,
      });
      res.statusCode = verdict.passed ? 200 : 403;
      res.end(
        JSON.stringify({
          allowed: verdict.passed,
          ...verdict,
        }),
      );
    } catch {
      res.statusCode = 400;
      res.end(JSON.stringify({ allowed: false, decision: "DENY", code: "MALFORMED_JSON" }));
    }
  };
}
