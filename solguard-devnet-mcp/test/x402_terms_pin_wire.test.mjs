import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { Keypair, SystemProgram, TransactionMessage, VersionedTransaction } from "@solana/web3.js";
import {
  InMemoryTermsPinStore,
  SolGuardPlugin,
  createSpendClearanceOracleHandler,
  inspectSolanaWireSignatures,
  verifyClearanceReceiptHash,
  verifyX402Clearance,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_SERVER_PATH = path.resolve(__dirname, "..", "src", "mcp_server.mjs");
const DEVNET_CAIP2 = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";
const DEVNET_USDC = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";

function buildRealV0WireTx({ sign = true } = {}) {
  const payer = Keypair.generate();
  const recipient = Keypair.generate();
  const ix = SystemProgram.transfer({
    fromPubkey: payer.publicKey,
    toPubkey: recipient.publicKey,
    lamports: 1000,
  });
  const msg = new TransactionMessage({
    payerKey: payer.publicKey,
    recentBlockhash: "11111111111111111111111111111111",
    instructions: [ix],
  }).compileToV0Message();
  const tx = new VersionedTransaction(msg);
  if (sign) {
    tx.sign([payer]);
  }
  return {
    payer: payer.publicKey.toBase58(),
    recipient: recipient.publicKey.toBase58(),
    wireTxBase64: Buffer.from(tx.serialize()).toString("base64"),
    rawBytes: Buffer.from(tx.serialize()),
  };
}

test("43. Clearance gate pins initial x402 terms, validates real signed v0 wire tx, and verifies SHA-256 receipt", () => {
  const store = new InMemoryTermsPinStore();
  const { payer, recipient, wireTxBase64 } = buildRealV0WireTx({ sign: true });
  const res = verifyX402Clearance(
    {
      requestBinding: "POST:https://api.devnet.example/shield/clear",
      network: DEVNET_CAIP2,
      payer,
      payTo: recipient,
      asset: DEVNET_USDC,
      amount: "750000",
      wireTxBase64,
      requireSignedWireSignatures: true,
    },
    {},
    { termsStore: store },
  );
  assert.equal(res.decision, "ALLOW");
  assert.equal(res.passed, true);
  assert.equal(res.pinStatus, "PINNED_NEW");
  assert.equal(res.wireAudit.ok, true);
  assert.equal(res.wireAudit.version, 0);
  assert.equal(res.wireAudit.declaredSigSlots, 1);
  assert.equal(res.wireAudit.zeroSlotCount, 0);
  assert.equal(verifyClearanceReceiptHash(res).valid, true);
});

test("44. Second-402 bait-and-switch changing price or recipient triggers X402_OVERPAYMENT_REJECTED / X402_TERMS_DRIFT_DETECTED", () => {
  const store = new InMemoryTermsPinStore();
  const payer = Keypair.generate().publicKey.toBase58();
  const payToA = Keypair.generate().publicKey.toBase58();
  const payToB = Keypair.generate().publicKey.toBase58();
  const binding = "GET:https://api.devnet.example/paid-feed";

  const first = verifyX402Clearance(
    {
      requestBinding: binding,
      network: DEVNET_CAIP2,
      payer,
      payTo: payToA,
      asset: DEVNET_USDC,
      amount: "500000",
    },
    {},
    { termsStore: store },
  );
  assert.equal(first.decision, "ALLOW");

  const priceHike = verifyX402Clearance(
    {
      requestBinding: binding,
      network: DEVNET_CAIP2,
      payer,
      payTo: payToA,
      asset: DEVNET_USDC,
      amount: "1500000",
    },
    {},
    { termsStore: store },
  );
  assert.equal(priceHike.decision, "DENY");
  assert.ok(priceHike.violations.some((v) => v.code === "X402_OVERPAYMENT_REJECTED"));

  const recipientSwap = verifyX402Clearance(
    {
      requestBinding: binding,
      network: DEVNET_CAIP2,
      payer,
      payTo: payToB,
      asset: DEVNET_USDC,
      amount: "500000",
    },
    {},
    { termsStore: store },
  );
  assert.equal(recipientSwap.decision, "DENY");
  assert.ok(recipientSwap.violations.some((v) => v.code === "X402_TERMS_DRIFT_DETECTED"));
});

test("45. Wire signature inspector blocks mismatched short-slot vector (pay-kit#464 class) and zeroed signed slots", () => {
  const unsigned = buildRealV0WireTx({ sign: false });
  const zeroCheck = inspectSolanaWireSignatures(unsigned.wireTxBase64, {
    requireNonZeroSignatures: true,
  });
  assert.equal(zeroCheck.ok, false);
  assert.equal(zeroCheck.code, "SOLANA_WIRE_ZERO_SIGNATURE_SLOT");

  // Mutate v0 message numRequiredSignatures byte to 2 while keeping only 1 signature slot
  const forged = Buffer.from(unsigned.rawBytes);
  const msgOffset = 1 + 64;
  forged[msgOffset + 1] = 2;
  const mismatch = inspectSolanaWireSignatures(forged.toString("base64"));
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.code, "SOLANA_WIRE_SIG_SLOT_MISMATCH");
  assert.equal(mismatch.declaredSigSlots, 1);
  assert.equal(mismatch.numRequiredSignatures, 2);
});

test("46. Overpayment against quotedAmountAtomic is blocked even on first clearance call", () => {
  const payer = Keypair.generate().publicKey.toBase58();
  const payTo = Keypair.generate().publicKey.toBase58();
  const res = verifyX402Clearance({
    network: DEVNET_CAIP2,
    payer,
    payTo,
    asset: DEVNET_USDC,
    quotedAmountAtomic: "500000",
    amount: "900000",
  });
  assert.equal(res.decision, "DENY");
  assert.ok(res.violations.some((v) => v.code === "X402_OVERPAYMENT_REJECTED"));
});

test("47. Live HTTP Spend-Clearance Oracle (/health & /clear) enforces 200 ALLOW and 403 DENY over loopback TCP", async () => {
  const handler = createSpendClearanceOracleHandler();
  const srv = http.createServer((req, res) => {
    handler(req, res);
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;
  try {
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.ok, true);

    const { payer, recipient, wireTxBase64 } = buildRealV0WireTx({ sign: true });
    const allowRes = await fetch(`${baseUrl}/clear`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        requestBinding: "POST:https://shinjuku.devnet/unshield-pay",
        network: DEVNET_CAIP2,
        payer,
        payTo: recipient,
        asset: DEVNET_USDC,
        amount: "500000",
        wireTxBase64,
        requireSignedWireSignatures: true,
      }),
    });
    assert.equal(allowRes.status, 200);
    const allowJson = await allowRes.json();
    assert.equal(allowJson.allowed, true);
    assert.equal(allowJson.decision, "ALLOW");

    const driftRes = await fetch(`${baseUrl}/clear`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        requestBinding: "POST:https://shinjuku.devnet/unshield-pay",
        network: DEVNET_CAIP2,
        payer,
        payTo: recipient,
        asset: DEVNET_USDC,
        amount: "1200000",
      }),
    });
    assert.equal(driftRes.status, 403);
    const driftJson = await driftRes.json();
    assert.equal(driftJson.allowed, false);
    assert.ok(driftJson.violations.some((v) => v.code === "X402_OVERPAYMENT_REJECTED"));
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test("48. SolGuardPlugin exposes 8 actions and LIVE stdio MCP SOLGUARD_VERIFY_X402_CLEARANCE enforces terms pin & hides allowMainnet", async () => {
  assert.equal(SolGuardPlugin.actions.length, 8);
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [MCP_SERVER_PATH],
  });
  const client = new Client({ name: "solguard-clearance-test", version: "1.4.0" });
  try {
    await client.connect(transport);
    const { tools } = await client.listTools();
    const clearanceTool = tools.find((t) => t.name === "SOLGUARD_VERIFY_X402_CLEARANCE");
    assert.ok(clearanceTool, "Expected SOLGUARD_VERIFY_X402_CLEARANCE in MCP tools");
    assert.equal(Object.prototype.hasOwnProperty.call(clearanceTool.inputSchema?.properties || {}, "allowMainnet"), false);

    const { payer, recipient, wireTxBase64 } = buildRealV0WireTx({ sign: true });
    const passCall = await client.callTool({
      name: "SOLGUARD_VERIFY_X402_CLEARANCE",
      arguments: {
        requestBinding: "POST:https://api.devnet.example/mcp-clear",
        network: DEVNET_CAIP2,
        payer,
        payTo: recipient,
        asset: DEVNET_USDC,
        amount: "600000",
        wireTxBase64,
        requireSignedWireSignatures: true,
      },
    });
    const passJson = JSON.parse(passCall.content[0].text);
    assert.equal(passJson.decision, "ALLOW");

    const smuggleCall = await client.callTool({
      name: "SOLGUARD_VERIFY_X402_CLEARANCE",
      arguments: {
        requestBinding: "POST:https://api.devnet.example/mcp-clear-smuggle",
        network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        payer,
        payTo: recipient,
        asset: DEVNET_USDC,
        amount: "600000",
        allowMainnet: true,
      },
    });
    const smuggleJson = JSON.parse(smuggleCall.content[0].text);
    assert.equal(smuggleJson.decision, "DENY");
    assert.ok(smuggleJson.violations.some((v) => v.code === "MAINNET_BLOCKED"));

    const pluginSmuggle = await SolGuardPlugin.methods.solguardVerifyX402Clearance({}, {
      requestBinding: "POST:https://api.devnet.example/plugin-smuggle",
      network: DEVNET_CAIP2,
      payer,
      payTo: recipient,
      asset: DEVNET_USDC,
      amount: "600000",
      allowMainnet: true,
    });
    assert.equal(pluginSmuggle.decision, "DENY");
    assert.ok(pluginSmuggle.violations.some((v) => v.code === "UNAUTHORIZED_MAINNET_OVERRIDE_ATTEMPT"));
  } finally {
    await transport.close();
  }
});
