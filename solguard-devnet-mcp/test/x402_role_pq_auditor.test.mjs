import test from "node:test";
import assert from "node:assert/strict";
import { Keypair } from "@solana/web3.js";
import {
  SOLANA_DEVNET_CAIP2,
  SOLANA_MAINNET_CAIP2,
  SolGuardPlugin,
  auditPostQuantumWireReadiness,
  auditSvmRoleSeparation,
  normalizeAndAuditPaidRouteScope,
  runFullRoleAndPqAudit,
  scanPaySemSourceDefects,
} from "../src/index.mjs";

const feeSponsor = Keypair.generate().publicKey.toBase58();
const economicUser = Keypair.generate().publicKey.toBase58();
const merchantPayTo = Keypair.generate().publicKey.toBase58();
const decoyWallet = Keypair.generate().publicKey.toBase58();

test("T49: SVM 3-way role separation passes when feePayer, economicPayer, and payTo are distinct and bound", () => {
  const res = auditSvmRoleSeparation({
    network: SOLANA_DEVNET_CAIP2,
    feePayer: feeSponsor,
    economicPayer: economicUser,
    payTo: merchantPayTo,
    transferDestination: merchantPayTo,
    claimedPayer: economicUser,
    requiredAmountAtomic: "750000",
    settledAmountAtomic: "750000",
  });
  assert.equal(res.passed, true);
  assert.equal(res.decision, "PASS");
  assert.equal(res.violations.length, 0);
});

test("T50: blocks arXiv:2612.36511 D3 feePayer-as-economicPayer role confusion", () => {
  const res = auditSvmRoleSeparation({
    network: SOLANA_DEVNET_CAIP2,
    feePayer: feeSponsor,
    economicPayer: economicUser,
    payTo: merchantPayTo,
    claimedPayer: feeSponsor,
    requiredAmountAtomic: "750000",
    settledAmountAtomic: "750000",
  });
  assert.equal(res.passed, false);
  assert.equal(res.decision, "BLOCK");
  assert.ok(res.violations.some((v) => v.code === "X402_ROLE_CONFUSION_FEEPAYER_AS_PAYER"));
});

test("T51: blocks D3 feePayer == payTo and D8 recipient binding mismatch", () => {
  const res = auditSvmRoleSeparation({
    network: SOLANA_DEVNET_CAIP2,
    feePayer: merchantPayTo,
    economicPayer: economicUser,
    payTo: merchantPayTo,
    transferDestination: decoyWallet,
    requiredAmountAtomic: "750000",
    settledAmountAtomic: "750000",
  });
  assert.equal(res.passed, false);
  assert.ok(res.violations.some((v) => v.code === "X402_ROLE_CONFUSION_FEEPAYER_IS_PAYTO"));
  assert.ok(res.violations.some((v) => v.code === "X402_RECIPIENT_BINDING_MISMATCH"));
});

test("T52: blocks D6 atomic amount binding mismatch", () => {
  const res = auditSvmRoleSeparation({
    network: SOLANA_DEVNET_CAIP2,
    feePayer: feeSponsor,
    economicPayer: economicUser,
    payTo: merchantPayTo,
    requiredAmountAtomic: "1500000",
    settledAmountAtomic: "500000",
  });
  assert.equal(res.passed, false);
  assert.ok(res.violations.some((v) => v.code === "X402_AMOUNT_BINDING_MISMATCH"));
});

test("T53: D5 route scope passes exact segment boundary and blocks traversal + partial-prefix collision", () => {
  const ok = normalizeAndAuditPaidRouteScope({
    requestPath: "/api/paid/route-quote?pair=BONK_mSOL",
    protectedPrefix: "/api/paid",
  });
  assert.equal(ok.passed, true);
  assert.equal(ok.normalizedPath, "/api/paid/route-quote");

  const traversal = normalizeAndAuditPaidRouteScope({
    requestPath: "/api/paid/../free/leak",
    protectedPrefix: "/api/paid",
  });
  assert.equal(traversal.passed, false);
  assert.ok(traversal.violations.some((v) => v.code === "X402_ROUTE_SCOPE_TRAVERSAL"));

  const partialPrefix = normalizeAndAuditPaidRouteScope({
    requestPath: "/api/paid-admin-bypass/secret",
    protectedPrefix: "/api/paid",
  });
  assert.equal(partialPrefix.passed, false);
  assert.ok(partialPrefix.violations.some((v) => v.code === "X402_ROUTE_SCOPE_OUT_OF_BOUNDARY"));
});

test("T54: PaySem static scanner catches D2 float math, D3 feePayer confusion, D5 startsWith, and D9 auto-resign", () => {
  const buggy = `
    if (req.url.startsWith('/paid')) {
      const usd = parseFloat(req.headers['x-amount']);
      const payer = tx.signatures[0];
      return verify({ onSecond402: 'autoSign' });
    }
  `;
  const scan = scanPaySemSourceDefects(buggy);
  assert.equal(scan.passed, false);
  const classes = new Set(scan.findings.map((f) => f.defectClass));
  assert.ok(classes.has("D2"));
  assert.ok(classes.has("D3"));
  assert.ok(classes.has("D5"));
  assert.ok(classes.has("D9"));
});

test("T55: PaySem static scanner passes clean BigInt + boundary-safe SolGuard snippet", () => {
  const clean = `
    const amt = BigInt(requirement.amount);
    if (normalizedPath === '/api/paid' || normalizedPath.startsWith('/api/paid/')) {
      return verifyX402Clearance({ amountAtomic: amt });
    }
  `;
  const scan = scanPaySemSourceDefects(clean);
  assert.equal(scan.passed, true);
  assert.equal(scan.findingCount, 0);
});

test("T56: Solana PQ wire audit passes Falcon-512 inside 1232B MTU and flags ML-DSA-44 legacy MTU overflow", () => {
  const falcon = auditPostQuantumWireReadiness({
    pqScheme: "falcon-512",
    baseMessageBytes: 204,
    signatureCount: 1,
  });
  assert.equal(falcon.passed, true);
  assert.equal(falcon.projectedWireBytes, 871);
  assert.equal(falcon.legacyMtuOverflowBytes, 0);

  const mldsaLegacy = auditPostQuantumWireReadiness({
    pqScheme: "ml-dsa-44",
    baseMessageBytes: 204,
    signatureCount: 1,
    allowExtendedSimdMtu: false,
  });
  assert.equal(mldsaLegacy.passed, false);
  assert.equal(mldsaLegacy.projectedWireBytes, 2625);
  assert.equal(mldsaLegacy.legacyMtuOverflowBytes, 1393);
  assert.ok(mldsaLegacy.violations.some((v) => v.code === "PQ_LEGACY_MTU_EXCEEDED"));
});

test("T57: Ed25519 without PQ recovery key is flagged ahead of Feb 2027 Solana PQ milestone", () => {
  const legacy = auditPostQuantumWireReadiness({
    pqScheme: "ed25519",
    hasRecoveryRegistryKey: false,
  });
  assert.equal(legacy.passed, false);
  assert.ok(legacy.violations.some((v) => v.code === "PQ_LEGACY_ED25519_NO_RECOVERY_KEY"));

  const migrated = auditPostQuantumWireReadiness({
    pqScheme: "ed25519",
    hasRecoveryRegistryKey: true,
  });
  assert.equal(migrated.passed, true);
});

test("T58: SolGuardPlugin exposes 9th MCP tool SOLGUARD_AUDIT_X402_ROLE_AND_PQ with out-of-band mainnet lock", async () => {
  const tool = SolGuardPlugin.actions.find((a) => a.name === "SOLGUARD_AUDIT_X402_ROLE_AND_PQ");
  assert.ok(tool);
  assert.equal("allowMainnet" in tool.schema.shape, false);

  const smuggled = await tool.handler({}, {
    network: SOLANA_MAINNET_CAIP2,
    feePayer: feeSponsor,
    economicPayer: economicUser,
    payTo: merchantPayTo,
    requiredAmountAtomic: "500000",
    settledAmountAtomic: "500000",
    allowMainnet: true,
  });
  assert.equal(smuggled.passed, false);
  assert.ok(smuggled.violations.some((v) => v.code === "UNAUTHORIZED_MAINNET_OVERRIDE_ATTEMPT"));

  const fullPass = runFullRoleAndPqAudit({
    network: SOLANA_DEVNET_CAIP2,
    feePayer: feeSponsor,
    economicPayer: economicUser,
    payTo: merchantPayTo,
    requiredAmountAtomic: "500000",
    settledAmountAtomic: "500000",
    requestPath: "/api/paid/quote",
    protectedPrefix: "/api/paid",
    pqScheme: "falcon-512",
    baseMessageBytes: 204,
    signatureCount: 1,
  });
  assert.equal(fullPass.passed, true);
  assert.match(fullPass.auditReceiptHash, /^[a-f0-9]{64}$/);
});
