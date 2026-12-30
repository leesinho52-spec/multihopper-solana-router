import { PublicKey } from "@solana/web3.js";
import {
  SOLANA_CAIP2_NETWORKS,
  canonicalizeJson,
  sha256Hex,
} from "./x402_mandate_gate.mjs";
import { SOLANA_MAX_WIRE_BYTES } from "./x402_terms_pin_wire_guard.mjs";

export const SOLANA_DEVNET_CAIP2 = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";
export const SOLANA_MAINNET_CAIP2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";

export const PAYSEM_9_CLASSES = Object.freeze([
  { id: "D1", name: "Settlement inconsistency", desc: "Fulfilling paid resource before atomic settlement confirmation." },
  { id: "D2", name: "Asset / unit / network mismatch", desc: "Floating-point amount math or missing CAIP-2 network/mint pinning." },
  { id: "D3", name: "Spender & fee-payer role confusion", desc: "Confusing Solana feePayer sponsor with economic SPL payer or payTo merchant." },
  { id: "D4", name: "Payment header & version mismatch", desc: "Accepting mismatched v1/v2 x402 headers or unsanitized CRLF metadata." },
  { id: "D5", name: "Paid-resource scoping fail-open", desc: "Naive startsWith/raw-path matching allowing traversal or query bypass." },
  { id: "D6", name: "Amount binding failure", desc: "Settled atomic units differ from advertised PaymentRequirements amount." },
  { id: "D7", name: "Authorization validity & replay", desc: "Ignoring payment expiry, validBefore, or anti-replay nonce uniqueness." },
  { id: "D8", name: "Recipient binding omission", desc: "Token transfer destination not strictly bound to merchant payTo." },
  { id: "D9", name: "Client retry-state drift", desc: "Retrying second-402 challenge after price/recipient/network mutation." },
]);

export const SOLANA_PQ_SCHEMES = Object.freeze({
  ed25519: { sigBytes: 64, pkBytes: 32, quantumSafe: false, status: "LEGACY_PRE_FEB_2027" },
  "falcon-512": { sigBytes: 666, pkBytes: 897, quantumSafe: true, status: "SOLANA_PQ_WG_TARGET" },
  "ml-dsa-44": { sigBytes: 2420, pkBytes: 1312, quantumSafe: true, status: "SOLANA_PQ_WG_TARGET" },
  "slh-dsa-128s": { sigBytes: 7856, pkBytes: 32, quantumSafe: true, status: "SOLANA_PQ_WG_TARGET" },
});

function isValidPubkey(val) {
  if (typeof val !== "string" || !val.trim()) return false;
  try {
    new PublicKey(val.trim());
    return true;
  } catch {
    return false;
  }
}

function parseAtomicBigInt(val) {
  if (typeof val === "bigint") return val;
  if (typeof val === "number") {
    if (!Number.isSafeInteger(val) || val < 0) return null;
    return BigInt(val);
  }
  if (typeof val === "string" && /^\d+$/.test(val.trim())) {
    return BigInt(val.trim());
  }
  return null;
}

/**
 * Enforce strict 3-way Solana x402 role separation (`scheme_exact_svm.md` + arXiv:2612.36511 D3/D6/D8):
 * Client economicPayer !== feePayer sponsor confusion, economicPayer !== payTo,
 * transferDestination === payTo, and BigInt settledAmountAtomic === requiredAmountAtomic.
 */
export function auditSvmRoleSeparation(input = {}, policyOverrides = {}) {
  const obj = input && typeof input === "object" ? input : {};
  const allowMainnet = policyOverrides.allowMainnet === true;
  const allowSelfSponsored = policyOverrides.allowSelfSponsored === true;
  const violations = [];

  const smuggledMainnet =
    obj.allowMainnet === true ||
    String(obj.allowMainnet ?? "").trim().toLowerCase() === "true" ||
    obj.allowMainnet === 1;
  if (smuggledMainnet) {
    violations.push({
      code: "UNAUTHORIZED_MAINNET_OVERRIDE_ATTEMPT",
      defectClass: "D2",
      message: "Caller attempted to pass allowMainnet inside untrusted tool arguments.",
    });
  }

  const network = String(obj.network || SOLANA_DEVNET_CAIP2).trim();
  if ((network === SOLANA_MAINNET_CAIP2 || network === "mainnet") && !allowMainnet) {
    violations.push({
      code: "MAINNET_LOCKED_OUT_OF_BAND",
      defectClass: "D2",
      message: "Mainnet x402 role audit is locked unless authorized out-of-band.",
    });
  }

  const feePayer = String(obj.feePayer || "").trim();
  const economicPayer = String(obj.economicPayer || "").trim();
  const payTo = String(obj.payTo || "").trim();
  const transferDestination = String(obj.transferDestination || payTo).trim();
  const claimedPayer = String(obj.claimedPayer || economicPayer).trim();

  for (const [label, key] of [
    ["feePayer", feePayer],
    ["economicPayer", economicPayer],
    ["payTo", payTo],
    ["transferDestination", transferDestination],
  ]) {
    if (!isValidPubkey(key)) {
      violations.push({
        code: "INVALID_SOLANA_ROLE_PUBKEY",
        defectClass: "D3",
        message: `Role '${label}' is missing or not a valid base58 Solana public key.`,
      });
    }
  }

  if (feePayer && payTo && feePayer === payTo && !allowSelfSponsored) {
    violations.push({
      code: "X402_ROLE_CONFUSION_FEEPAYER_IS_PAYTO",
      defectClass: "D3",
      message: "Sponsor feePayer matches merchant payTo; facilitator sponsorship must remain separated from merchant account.",
    });
  }

  if (feePayer && economicPayer && claimedPayer && claimedPayer === feePayer && feePayer !== economicPayer) {
    violations.push({
      code: "X402_ROLE_CONFUSION_FEEPAYER_AS_PAYER",
      defectClass: "D3",
      message: "Authorization verified sponsor feePayer instead of economic SPL token payer (arXiv:2612.36511 D3).",
    });
  }

  if (economicPayer && payTo && economicPayer === payTo) {
    violations.push({
      code: "X402_ROLE_CONFUSION_SAME_PAYER_MERCHANT",
      defectClass: "D3",
      message: "Economic payer equals merchant payTo (circular self-payment).",
    });
  }

  if (payTo && transferDestination && transferDestination !== payTo) {
    violations.push({
      code: "X402_RECIPIENT_BINDING_MISMATCH",
      defectClass: "D8",
      message: "SPL transfer destination does not match advertised payTo merchant.",
    });
  }

  const reqAmt = parseAtomicBigInt(obj.requiredAmountAtomic);
  const settledAmt = parseAtomicBigInt(obj.settledAmountAtomic ?? obj.requiredAmountAtomic);
  if (reqAmt === null || reqAmt <= 0n || settledAmt === null) {
    violations.push({
      code: "X402_INVALID_ATOMIC_AMOUNT",
      defectClass: "D6",
      message: "requiredAmountAtomic and settledAmountAtomic must be positive integer atomic strings.",
    });
  } else if (settledAmt !== reqAmt) {
    violations.push({
      code: "X402_AMOUNT_BINDING_MISMATCH",
      defectClass: "D6",
      message: `Settled atomic amount (${settledAmt}) does not match required price (${reqAmt}).`,
    });
  }

  const passed = violations.length === 0;
  return {
    passed,
    decision: passed ? "PASS" : "BLOCK",
    network,
    roles: { feePayer, economicPayer, payTo, transferDestination, claimedPayer },
    requiredAmountAtomic: reqAmt !== null ? reqAmt.toString() : null,
    settledAmountAtomic: settledAmt !== null ? settledAmt.toString() : null,
    violations,
  };
}

/**
 * Normalize request paths and fail-closed against D5 paid-resource scoping bypasses
 * (path traversal, double percent-encoding, query smuggling, partial prefix collision).
 */
export function normalizeAndAuditPaidRouteScope(input = {}) {
  const obj = input && typeof input === "object" ? input : {};
  const rawPath = String(obj.requestPath || "").trim();
  const protectedPrefixRaw = String(obj.protectedPrefix || "/api/paid").trim();
  const violations = [];

  if (!rawPath.startsWith("/")) {
    violations.push({
      code: "X402_ROUTE_SCOPE_INVALID_PATH",
      defectClass: "D5",
      message: "Request path must begin with '/'.",
    });
  }

  const pathOnly = rawPath.split(/[?#]/, 1)[0];
  let decodedOnce = pathOnly;
  try {
    decodedOnce = decodeURIComponent(pathOnly);
  } catch {
    violations.push({
      code: "X402_ROUTE_SCOPE_MALFORMED_ENCODING",
      defectClass: "D5",
      message: "Malformed percent-encoding in paid route path.",
    });
  }

  if (/%2e|%2f|%5c|\\/i.test(decodedOnce) || /%25/i.test(pathOnly)) {
    violations.push({
      code: "X402_ROUTE_SCOPE_DOUBLE_ENCODED",
      defectClass: "D5",
      message: "Detected double-encoded or backslash traversal characters in paid route path.",
    });
  }

  const normPrefix = "/" + protectedPrefixRaw.replace(/^\/+|\/+$/g, "");
  const segments = [];
  let escapedRoot = false;
  for (const seg of decodedOnce.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (segments.length === 0) {
        escapedRoot = true;
      } else {
        segments.pop();
      }
      continue;
    }
    segments.push(seg);
  }
  const normalizedPath = "/" + segments.join("/");
  if (escapedRoot || decodedOnce.includes("..")) {
    violations.push({
      code: "X402_ROUTE_SCOPE_TRAVERSAL",
      defectClass: "D5",
      message: "Path traversal segments ('..') detected in paid route path.",
    });
  }

  const boundaryMatched =
    normalizedPath === normPrefix || normalizedPath.startsWith(`${normPrefix}/`);
  if (!boundaryMatched) {
    violations.push({
      code: "X402_ROUTE_SCOPE_OUT_OF_BOUNDARY",
      defectClass: "D5",
      message: `Normalized path '${normalizedPath}' is outside protected segment boundary '${normPrefix}'.`,
    });
  }

  const passed = violations.length === 0;
  return {
    passed,
    decision: passed ? "PASS" : "BLOCK",
    rawPath,
    normalizedPath,
    protectedPrefix: normPrefix,
    boundaryMatched,
    violations,
  };
}

/**
 * Deterministic static scanner inspired by PaySem (`arXiv:2612.36511`) covering D1..D9 defect classes.
 */
export function scanPaySemSourceDefects(sourceCode) {
  const code = String(sourceCode || "");
  const lines = code.split(/\r?\n/);
  const rules = [
    {
      defectClass: "D1",
      code: "PAYSEM_D1_EARLY_FULFILLMENT",
      re: /(?:res\.(?:send|json|end)|return\s+NextResponse\.json).*\/\/\s*before\s*settle|settle.*after\s*response/i,
      message: "Potential D1 settlement inconsistency: response sent before settlement verification.",
    },
    {
      defectClass: "D2",
      code: "PAYSEM_D2_FLOAT_AMOUNT_MATH",
      re: /\bparseFloat\s*\([^)]*(?:amount|price|lamports|usdc)/i,
      message: "D2 unit/precision risk: parseFloat used on payment amount instead of integer BigInt.",
    },
    {
      defectClass: "D3",
      code: "PAYSEM_D3_FEEPAYER_AS_PAYER",
      re: /(?:payer|sender)\s*={1,3}\s*(?:tx\.)?(?:feePayer|signatures\[0\])/i,
      message: "D3 role confusion: feePayer or signature[0] treated as economic payer.",
    },
    {
      defectClass: "D4",
      code: "PAYSEM_D4_UNSANITIZED_HEADER_REFLECT",
      re: /setHeader\([^,]+,\s*req\.headers\[/i,
      message: "D4 header risk: raw request header echoed without CRLF sanitization.",
    },
    {
      defectClass: "D5",
      code: "PAYSEM_D5_FAIL_OPEN_STARTSWITH",
      re: /req\.url\.startsWith\s*\(\s*['"][^'"]+['"]\s*\)/,
      message: "D5 scoping bypass: raw req.url.startsWith() lacks path normalization & segment boundary.",
    },
    {
      defectClass: "D6",
      code: "PAYSEM_D6_UNBOUND_SETTLE_AMOUNT",
      re: /settlePayment\s*\(\s*\{[^}]*\}\s*\)(?!.*requiredAmount)/,
      message: "D6 amount binding warning: settlePayment call lacks explicit requiredAmount comparison.",
    },
    {
      defectClass: "D7",
      code: "PAYSEM_D7_NO_REPLAY_CHECK",
      re: /allowExpired|skipReplayCheck\s*:\s*true/i,
      message: "D7 authorization validity defect: replay or expiry enforcement explicitly disabled.",
    },
    {
      defectClass: "D8",
      code: "PAYSEM_D8_WILDCARD_RECIPIENT",
      re: /payTo\s*:\s*['"]\*['"]|skipRecipientCheck\s*:\s*true/i,
      message: "D8 recipient binding omission: wildcard or skipped payTo check.",
    },
    {
      defectClass: "D9",
      code: "PAYSEM_D9_AUTO_RESIGN_SECOND_402",
      re: /onSecond402\s*:\s*['"]?autoSign['"]?|ignoreTermsDrift\s*:\s*true/i,
      message: "D9 retry-state drift: client blindly re-signs altered second-402 challenge.",
    },
  ];

  const findings = [];
  lines.forEach((lineText, idx) => {
    for (const rule of rules) {
      if (rule.re.test(lineText)) {
        findings.push({
          defectClass: rule.defectClass,
          code: rule.code,
          line: idx + 1,
          snippet: lineText.trim().slice(0, 140),
          message: rule.message,
        });
      }
    }
  });

  const passed = findings.length === 0;
  return {
    passed,
    decision: passed ? "PASS" : "BLOCK",
    classesChecked: PAYSEM_9_CLASSES.length,
    findingCount: findings.length,
    findings,
  };
}

/**
 * Audit Solana Post-Quantum wire MTU headroom & recovery-registry readiness
 * aligned with Solana PQ Working Group (`Falcon-512`, `ML-DSA-44`, `SLH-DSA-128s`, Feb 2027 deadline).
 */
export function auditPostQuantumWireReadiness(input = {}) {
  const obj = input && typeof input === "object" ? input : {};
  const schemeKey = String(obj.pqScheme || "falcon-512").trim().toLowerCase();
  const scheme = SOLANA_PQ_SCHEMES[schemeKey];
  if (!scheme) {
    return {
      passed: false,
      decision: "BLOCK",
      violations: [{
        code: "PQ_UNSUPPORTED_SCHEME",
        message: `Unsupported pqScheme '${schemeKey}'. Expected one of ${Object.keys(SOLANA_PQ_SCHEMES).join(", ")}.`,
      }],
    };
  }

  const baseMessageBytes = Number.isInteger(obj.baseMessageBytes) && obj.baseMessageBytes > 0
    ? obj.baseMessageBytes
    : 204;
  const signatureCount = Number.isInteger(obj.signatureCount) && obj.signatureCount > 0
    ? obj.signatureCount
    : 1;
  const hasRecoveryRegistryKey = obj.hasRecoveryRegistryKey === true;
  const allowExtendedSimdMtu = obj.allowExtendedSimdMtu === true;

  const projectedWireBytes = 1 + signatureCount * scheme.sigBytes + baseMessageBytes;
  const legacyMtuOverflowBytes = Math.max(0, projectedWireBytes - SOLANA_MAX_WIRE_BYTES);
  const violations = [];

  if (!scheme.quantumSafe && !hasRecoveryRegistryKey) {
    violations.push({
      code: "PQ_LEGACY_ED25519_NO_RECOVERY_KEY",
      message: "Ed25519 signer lacks a registered post-quantum recovery key ahead of Solana Feb 2027 PQ milestone.",
    });
  }

  if (legacyMtuOverflowBytes > 0 && !allowExtendedSimdMtu) {
    violations.push({
      code: "PQ_LEGACY_MTU_EXCEEDED",
      message: `${schemeKey} wire payload (${projectedWireBytes}B) exceeds legacy ${SOLANA_MAX_WIRE_BYTES}B Solana packet MTU by ${legacyMtuOverflowBytes}B; enable SIMD extended MTU or off-chain SHA-256 attestation pinning.`,
    });
  }

  const passed = violations.length === 0;
  return {
    passed,
    decision: passed ? "PASS" : "BLOCK",
    pqScheme: schemeKey,
    quantumSafe: scheme.quantumSafe,
    status: scheme.status,
    sigBytesPerSigner: scheme.sigBytes,
    pkBytes: scheme.pkBytes,
    signatureCount,
    baseMessageBytes,
    projectedWireBytes,
    legacyMtuLimit: SOLANA_MAX_WIRE_BYTES,
    legacyMtuOverflowBytes,
    hasRecoveryRegistryKey,
    allowExtendedSimdMtu,
    recommendedMitigation:
      legacyMtuOverflowBytes > 0
        ? "Use chunked/SIMD extended transaction envelope or pin PQ attestation SHA-256 hash in memo/oracle."
        : "Fits inside legacy 1232B Solana packet MTU.",
    violations,
  };
}

/**
 * Combined MCP Tool #9 entrypoint: PaySem 9-class static + SVM role separation + D5 scope + PQ wire audit.
 */
export function runFullRoleAndPqAudit(input = {}, policyOverrides = {}) {
  const obj = input && typeof input === "object" ? input : {};
  const subResults = {};
  const violations = [];

  if (obj.feePayer || obj.economicPayer || obj.payTo || obj.allowMainnet !== undefined) {
    subResults.svmRole = auditSvmRoleSeparation(obj, policyOverrides);
    violations.push(...subResults.svmRole.violations);
  }
  if (obj.requestPath) {
    subResults.routeScope = normalizeAndAuditPaidRouteScope(obj);
    violations.push(...subResults.routeScope.violations);
  }
  if (obj.sourceSnippet) {
    subResults.paySemScan = scanPaySemSourceDefects(obj.sourceSnippet);
    for (const f of subResults.paySemScan.findings) {
      violations.push({ code: f.code, defectClass: f.defectClass, message: f.message });
    }
  }
  if (obj.pqScheme || obj.baseMessageBytes !== undefined) {
    subResults.pqWire = auditPostQuantumWireReadiness(obj);
    violations.push(...subResults.pqWire.violations);
  }

  if (Object.keys(subResults).length === 0) {
    violations.push({
      code: "AUDIT_INPUT_EMPTY",
      message: "Provide at least one audit vector (feePayer/economicPayer/payTo, requestPath, sourceSnippet, or pqScheme).",
    });
  }

  const passed = violations.length === 0;
  const receiptPayload = {
    tool: "SOLGUARD_AUDIT_X402_ROLE_AND_PQ",
    version: "1.5.0",
    passed,
    decision: passed ? "PASS" : "BLOCK",
    subResults,
    violationCodes: violations.map((v) => v.code),
  };
  return {
    ...receiptPayload,
    violations,
    canonicalPayload: canonicalizeJson(receiptPayload),
    auditReceiptHash: sha256Hex(receiptPayload),
  };
}
