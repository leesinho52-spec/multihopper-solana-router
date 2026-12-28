import crypto from "node:crypto";
import {
  parseX402PaymentRequired,
  sha256Hex,
  verifyX402PaymentIntent,
} from "./x402_mandate_gate.mjs";

const MAX_HEADER_BYTES = 16_384;
const CONTROL_CHAR_RE = /[\r\n\0]/;

export class InMemoryReplayStore {
  constructor(ttlMs = 15 * 60 * 1000) {
    this.ttlMs = ttlMs;
    this.settled = new Map();
  }

  _prune(nowMs) {
    for (const [k, exp] of this.settled.entries()) {
      if (exp <= nowMs) {
        this.settled.delete(k);
      }
    }
  }

  hasSettled(key, nowMs = Date.now()) {
    this._prune(nowMs);
    const exp = this.settled.get(key);
    return typeof exp === "number" && exp > nowMs;
  }

  markSettled(key, nowMs = Date.now()) {
    this._prune(nowMs);
    this.settled.set(key, nowMs + this.ttlMs);
  }

  size(nowMs = Date.now()) {
    this._prune(nowMs);
    return this.settled.size;
  }
}

export function sanitizeX402HeaderValue(rawValue, headerName = "PAYMENT-SIGNATURE") {
  if (rawValue === null || rawValue === undefined) {
    return { ok: false, code: "MISSING_PAYMENT_HEADER", error: `Missing ${headerName} header.` };
  }
  if (Array.isArray(rawValue)) {
    return { ok: false, code: "DUPLICATE_PAYMENT_HEADER", error: `Multiple ${headerName} headers rejected.` };
  }
  const str = String(rawValue);
  if (!str.trim()) {
    return { ok: false, code: "BLANK_PAYMENT_HEADER", error: `Blank ${headerName} header.` };
  }
  if (Buffer.byteLength(str, "utf8") > MAX_HEADER_BYTES) {
    return { ok: false, code: "OVERSIZED_PAYMENT_HEADER", error: `${headerName} exceeds ${MAX_HEADER_BYTES} bytes.` };
  }
  if (CONTROL_CHAR_RE.test(str)) {
    return {
      ok: false,
      code: "HEADER_INJECTION_BLOCKED",
      error: `Blocked CR/LF/NUL control sequence inside ${headerName}.`,
    };
  }
  return { ok: true, value: str.trim() };
}

export function derivePaymentReplayKey(requirement, rawHeader, receipt) {
  const explicitKey =
    requirement?.paymentNonce ||
    requirement?.nonce ||
    requirement?.txSignature ||
    requirement?.signature ||
    null;
  if (explicitKey && typeof explicitKey === "string" && explicitKey.trim()) {
    return `sig:${explicitKey.trim()}`;
  }
  return `hdr:${sha256Hex({ header: rawHeader, invoice: receipt?.invoiceSha256 || "" })}`;
}

export function buildX402ChallengeEnvelope({
  network = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
  asset = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
  payTo,
  amount = "750000",
  assetDecimals = 6,
  resource = "http://127.0.0.1/api/route-quote",
  description = "SolGuard-protected Solana telemetry endpoint",
  maxTimeoutSeconds = 120,
}) {
  return {
    x402Version: 2,
    resource,
    description,
    accepts: [
      {
        scheme: "exact",
        network,
        amount: String(amount),
        asset,
        assetDecimals,
        payTo,
        maxTimeoutSeconds,
      },
    ],
  };
}

/**
 * Fail-closed HTTP 402 Resource Server Middleware:
 * - Unpaid requests -> 402 + base64 PAYMENT-REQUIRED + Cache-Control: no-store
 * - Header CRLF / duplicate / oversized checks (pay-kit PR #464 hygiene)
 * - Out-of-band mainnet lock + decimal spoof + prompt injection checks
 * - Replay / Double-Credit protection -> 409 REPLAY_PAYMENT_REJECTED
 * - Broken-settle / Early-credit protection -> atomic commit only AFTER handler succeeds;
 *   failures return 502 SETTLEMENT_FAILED with X-SolGuard-Status: ROLLED_BACK and never burn replay key.
 */
export function createX402HttpMiddleware(config, handler) {
  const {
    payTo,
    network = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    asset = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
    amount = "750000",
    assetDecimals = 6,
    policyOverrides = {},
    replayStore = new InMemoryReplayStore(),
    settlePayment = async () => ({ settled: true }),
  } = config || {};

  if (!payTo) {
    throw new Error("createX402HttpMiddleware requires payTo address.");
  }

  return async function solguardHttpHandler(req, res) {
    const reqUrl = req.url || "/";
    const rawSig = req.headers?.["payment-signature"] ?? req.headers?.["x-payment"];

    if (rawSig === undefined) {
      const challenge = buildX402ChallengeEnvelope({
        network,
        asset,
        payTo,
        amount,
        assetDecimals,
        resource: reqUrl,
      });
      const b64 = Buffer.from(JSON.stringify(challenge), "utf8").toString("base64");
      res.writeHead(402, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "PAYMENT-REQUIRED": b64,
        "X-SolGuard-Status": "PAYMENT_REQUIRED",
      });
      res.end(JSON.stringify({ error: "Payment Required", x402Version: 2, accepts: challenge.accepts }));
      return;
    }

    const sanitized = sanitizeX402HeaderValue(rawSig, "PAYMENT-SIGNATURE");
    if (!sanitized.ok) {
      res.writeHead(400, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-SolGuard-Status": "HEADER_REJECTED",
      });
      res.end(JSON.stringify({ error: sanitized.error, code: sanitized.code }));
      return;
    }

    const parsed = parseX402PaymentRequired(sanitized.value);
    if (!parsed.ok) {
      res.writeHead(400, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-SolGuard-Status": "MALFORMED_PAYMENT",
      });
      res.end(JSON.stringify({ error: parsed.error, code: "MALFORMED_X402_INVOICE" }));
      return;
    }

    if (parsed.x402Version !== 2) {
      res.writeHead(400, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-SolGuard-Status": "VERSION_MISMATCH",
      });
      res.end(JSON.stringify({ error: "Only x402Version 2 is accepted.", code: "UNSUPPORTED_X402_VERSION" }));
      return;
    }

    const reqObj = parsed.requirement;
    const expectedPayTo = payTo;
    const mergedPolicy = {
      ...policyOverrides,
      allowedPayTo: policyOverrides.allowedPayTo || [expectedPayTo],
      allowedAssets: policyOverrides.allowedAssets || [asset],
    };

    const receipt = verifyX402PaymentIntent(sanitized.value, mergedPolicy);
    if (!receipt.passed) {
      res.writeHead(403, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-SolGuard-Status": "MANDATE_BLOCKED",
        "X-SolGuard-Receipt": receipt.receiptHash,
      });
      res.end(JSON.stringify({ error: "Payment blocked by SolGuard mandate", receipt }));
      return;
    }

    if (BigInt(receipt.amountAtomic) < BigInt(amount)) {
      res.writeHead(402, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-SolGuard-Status": "UNDERPAID",
      });
      res.end(
        JSON.stringify({
          error: "Underpaid x402 invoice",
          code: "INSUFFICIENT_PAYMENT_AMOUNT",
          requiredAtomic: String(amount),
          providedAtomic: receipt.amountAtomic,
        }),
      );
      return;
    }

    const replayKey = derivePaymentReplayKey(reqObj, sanitized.value, receipt);
    if (replayStore.hasSettled(replayKey)) {
      res.writeHead(409, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-SolGuard-Status": "REPLAY_BLOCKED",
      });
      res.end(
        JSON.stringify({
          error: "Duplicate payment proof rejected (anti-double-credit)",
          code: "REPLAY_PAYMENT_REJECTED",
          replayKeyHash: crypto.createHash("sha256").update(replayKey).digest("hex").slice(0, 16),
        }),
      );
      return;
    }

    // Anti-early-credit: verify settlement AND produce response BEFORE marking replayKey as settled.
    let settleOutcome;
    let bodyPayload;
    try {
      settleOutcome = await settlePayment({ reqObj, receipt, replayKey });
      if (!settleOutcome || settleOutcome.settled !== true) {
        throw new Error(settleOutcome?.reason || "Settlement did not finalize.");
      }
      bodyPayload = await handler(req, { receipt, replayKey, settleOutcome });
    } catch (err) {
      res.writeHead(502, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-SolGuard-Status": "ROLLED_BACK",
      });
      res.end(
        JSON.stringify({
          error: "Settlement or fulfillment failed; credit rolled back (no early credit).",
          code: "SETTLEMENT_FAILED",
          detail: err instanceof Error ? err.message : String(err),
        }),
      );
      return;
    }

    replayStore.markSettled(replayKey);
    const paymentResponse = Buffer.from(
      JSON.stringify({
        settled: true,
        network: receipt.normalizedNetwork,
        receiptHash: receipt.receiptHash,
        settlementRef: settleOutcome.txSignature || "devnet-simulated-commit",
      }),
      "utf8",
    ).toString("base64");

    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "PAYMENT-RESPONSE": paymentResponse,
      "X-SolGuard-Status": "SETTLED_OK",
      "X-SolGuard-Receipt": receipt.receiptHash,
    });
    res.end(typeof bodyPayload === "string" ? bodyPayload : JSON.stringify(bodyPayload));
  };
}

/**
 * Live HTTP 402 Conformance Prober (unpaid-only safe by default; never spends real funds).
 * Checks R0 (HTTP 402 status), R1 (Cache-Control: no-store), R2 (valid PAYMENT-REQUIRED envelope),
 * R3 (mainnet safety / CAIP-2 Devnet check), and optional malformed-header probe.
 */
export async function probeX402HttpEndpoint(url, options = {}) {
  const { policyOverrides = {}, timeoutMs = 8000, runMalformedProbe = true } = options;
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw new Error(`Invalid endpoint URL: ${url}`);
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error(`Unsupported protocol '${parsedUrl.protocol}'; only http/https allowed.`);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let unpaidRes;
  let unpaidText = "";
  try {
    unpaidRes = await fetch(parsedUrl.toString(), { method: "GET", signal: controller.signal });
    unpaidText = await unpaidRes.text();
  } finally {
    clearTimeout(timer);
  }

  const cacheControl = (unpaidRes.headers.get("cache-control") || "").toLowerCase();
  const paymentRequiredHeader =
    unpaidRes.headers.get("payment-required") || unpaidRes.headers.get("x-payment-required");

  const checks = [];
  checks.push({
    id: "R0_UNPAID_402",
    passed: unpaidRes.status === 402,
    detail: `HTTP ${unpaidRes.status} (expected 402)`,
  });
  checks.push({
    id: "R1_NO_STORE_CACHE",
    passed: cacheControl.includes("no-store"),
    detail: `Cache-Control: ${cacheControl || "missing"}`,
  });

  let mandateAudit = null;
  let parsedChallengeOk = false;
  if (paymentRequiredHeader) {
    const parsed = parseX402PaymentRequired(paymentRequiredHeader);
    parsedChallengeOk = parsed.ok;
    if (parsed.ok) {
      mandateAudit = verifyX402PaymentIntent(paymentRequiredHeader, policyOverrides);
    }
  }
  checks.push({
    id: "R2_PAYMENT_REQUIRED_HEADER",
    passed: Boolean(paymentRequiredHeader) && parsedChallengeOk,
    detail: paymentRequiredHeader ? (parsedChallengeOk ? "Valid x402 envelope" : "Malformed header") : "Header missing",
  });
  checks.push({
    id: "R3_SOLGUARD_MANDATE_SAFE",
    passed: Boolean(mandateAudit && mandateAudit.passed),
    detail: mandateAudit
      ? `${mandateAudit.decision} (${mandateAudit.normalizedNetwork}, $${mandateAudit.amountUsd})`
      : "No auditable mandate",
  });

  if (runMalformedProbe) {
    const badRes = await fetch(parsedUrl.toString(), {
      method: "GET",
      headers: { "PAYMENT-SIGNATURE": "not-valid-base64-or-json!!!" },
    });
    checks.push({
      id: "R4_MALFORMED_REJECTED",
      passed: badRes.status === 400 || badRes.status === 402 || badRes.status === 403,
      detail: `Malformed PAYMENT-SIGNATURE returned HTTP ${badRes.status}`,
    });
  }

  const passedCount = checks.filter((c) => c.passed).length;
  const totalChecks = checks.length;
  const core = {
    endpoint: parsedUrl.toString(),
    conformancePassed: passedCount === totalChecks,
    passedCount,
    totalChecks,
    unpaidStatus: unpaidRes.status,
    unpaidBodyBytes: Buffer.byteLength(unpaidText, "utf8"),
    mandateReceiptHash: mandateAudit?.receiptHash || null,
    checks,
    verifiedBy: "solguard-x402-conformance-probe-v1",
  };
  return { ...core, probeHash: sha256Hex(core) };
}
