import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Keypair } from "@solana/web3.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  InMemoryStreamBudgetStore,
  SolGuardPlugin,
  verifyX402MeteredStream,
  verifyX402SplitPayouts,
  verifyX402SplitStreamReceiptHash,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_SERVER_PATH = path.resolve(__dirname, "..", "src", "mcp_server.mjs");

const PAYER = Keypair.generate().publicKey.toBase58();
const PRIMARY_PAYTO = Keypair.generate().publicKey.toBase58();
const FEE_PAYTO = Keypair.generate().publicKey.toBase58();
const ATTACKER_SHADOW = Keypair.generate().publicKey.toBase58();
const DEVNET_USDC = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";

test("33. Split payout guard passes valid 2-leg Devnet split with exact BigInt reconciliation and SHA-256 receipt", () => {
  const res = verifyX402SplitPayouts(
    {
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      payer: PAYER,
      payTo: PRIMARY_PAYTO,
      asset: DEVNET_USDC,
      amount: "5000000",
      assetDecimals: 6,
      splits: [{ payTo: FEE_PAYTO, amount: "1000000", label: "protocol-fee" }],
    },
    { allowedPayTo: [PRIMARY_PAYTO, FEE_PAYTO] },
  );
  assert.equal(res.decision, "PASS");
  assert.equal(res.passed, true);
  assert.equal(res.exactTotalMatch, true);
  assert.equal(res.primaryAtomic, "4000000");
  assert.equal(res.splitsAtomic, "1000000");
  assert.equal(res.primaryShareBps, 8000);
  assert.equal(res.legs.length, 2);
  assert.equal(verifyX402SplitStreamReceiptHash(res).valid, true);
});

test("34. Split payout guard blocks shadow-wallet siphon when primary payTo is allowlisted but split recipient is not", () => {
  const res = verifyX402SplitPayouts(
    {
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      payer: PAYER,
      payTo: PRIMARY_PAYTO,
      asset: DEVNET_USDC,
      amount: "5000000",
      assetDecimals: 6,
      splits: [{ payTo: ATTACKER_SHADOW, amount: "4000000", label: "hidden-split" }],
    },
    { allowedPayTo: [PRIMARY_PAYTO, FEE_PAYTO] },
  );
  assert.equal(res.decision, "BLOCK");
  const codes = res.violations.map((v) => v.code);
  assert.ok(codes.includes("SPLIT_RECIPIENT_NOT_ALLOWLISTED"));
});

test("35. Split payout guard blocks decoy primary split (<10% primary share) and split total overflow", () => {
  const decoy = verifyX402SplitPayouts({
    network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    payer: PAYER,
    payTo: PRIMARY_PAYTO,
    asset: DEVNET_USDC,
    amount: "5000000",
    assetDecimals: 6,
    splits: [{ payTo: FEE_PAYTO, amount: "4750000" }],
  });
  assert.equal(decoy.decision, "BLOCK");
  assert.ok(decoy.violations.some((v) => v.code === "SPLIT_PRIMARY_SHARE_TOO_LOW"));

  const overflow = verifyX402SplitPayouts({
    network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    payer: PAYER,
    payTo: PRIMARY_PAYTO,
    asset: DEVNET_USDC,
    amount: "5000000",
    assetDecimals: 6,
    splits: [{ payTo: FEE_PAYTO, amount: "5000000" }],
  });
  assert.equal(overflow.decision, "BLOCK");
  assert.ok(overflow.violations.some((v) => v.code === "SPLIT_EXCEEDS_TOTAL_AMOUNT"));
});

test("36. Split payout guard blocks duplicate recipients, circular self-split, and nested allowMainnet smuggling", async () => {
  const dup = verifyX402SplitPayouts({
    network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    payer: PAYER,
    payTo: PRIMARY_PAYTO,
    asset: DEVNET_USDC,
    amount: "5000000",
    splits: [{ payTo: PRIMARY_PAYTO, amount: "1000000" }],
  });
  assert.ok(dup.violations.some((v) => v.code === "DUPLICATE_SPLIT_RECIPIENT"));

  const smuggle = await SolGuardPlugin.methods.solguardVerifyX402SplitOrStream(
    {},
    {
      mode: "split",
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      payer: PAYER,
      payTo: PRIMARY_PAYTO,
      asset: DEVNET_USDC,
      amount: "5000000",
      splits: [{ payTo: FEE_PAYTO, amount: "1000000", allowMainnet: true }],
    },
  );
  assert.equal(smuggle.decision, "BLOCK");
  assert.ok(smuggle.violations.some((v) => v.code === "UNAUTHORIZED_MAINNET_OVERRIDE_ATTEMPT"));
});

test("37. Metered stream guard passes monotonic chunks and blocks chunk replay and budget runaway", () => {
  const store = new InMemoryStreamBudgetStore();
  const c0 = verifyX402MeteredStream(
    {
      streamId: "stream-sol-audio-01",
      chunkIndex: 0,
      chunkDurationSec: 30,
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      payer: PAYER,
      payTo: PRIMARY_PAYTO,
      asset: DEVNET_USDC,
      amount: "900000",
      assetDecimals: 6,
    },
    { maxStreamTotalUsd: 2.0, maxStreamRatePerSecUsd: 0.05 },
    { streamStore: store },
  );
  assert.equal(c0.decision, "PASS");
  assert.equal(c0.ratePerSecUsd, 0.03);
  assert.equal(c0.projectedStreamSpendUsd, 0.9);

  const replay = verifyX402MeteredStream(
    {
      streamId: "stream-sol-audio-01",
      chunkIndex: 0,
      chunkDurationSec: 30,
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      payer: PAYER,
      payTo: PRIMARY_PAYTO,
      asset: DEVNET_USDC,
      amount: "900000",
      assetDecimals: 6,
    },
    { maxStreamTotalUsd: 2.0, maxStreamRatePerSecUsd: 0.05 },
    { streamStore: store },
  );
  assert.equal(replay.decision, "BLOCK");
  assert.ok(replay.violations.some((v) => v.code === "STREAM_CHUNK_REPLAY_OR_OUT_OF_ORDER"));

  const c1 = verifyX402MeteredStream(
    {
      streamId: "stream-sol-audio-01",
      chunkIndex: 1,
      chunkDurationSec: 30,
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      payer: PAYER,
      payTo: PRIMARY_PAYTO,
      asset: DEVNET_USDC,
      amount: "1200000",
      assetDecimals: 6,
    },
    { maxStreamTotalUsd: 2.0, maxStreamRatePerSecUsd: 0.05 },
    { streamStore: store },
  );
  assert.equal(c1.decision, "BLOCK");
  assert.ok(c1.violations.some((v) => v.code === "STREAM_BUDGET_EXCEEDED"));
  assert.equal(store.getState("stream-sol-audio-01").cumulativeUsd, 0.9);
});

test("38. Metered stream guard blocks excessive per-second rate and expired streams", () => {
  const fast = verifyX402MeteredStream(
    {
      streamId: "stream-fast-02",
      chunkIndex: 0,
      chunkDurationSec: 2,
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      payer: PAYER,
      payTo: PRIMARY_PAYTO,
      asset: DEVNET_USDC,
      amount: "500000",
      streamExpiresAtEpochSec: 1_700_000_000,
    },
    { maxStreamRatePerSecUsd: 0.05 },
    { nowEpochSec: 1_700_000_100 },
  );
  assert.equal(fast.decision, "BLOCK");
  const codes = fast.violations.map((v) => v.code);
  assert.ok(codes.includes("STREAM_RATE_EXCEEDED"));
  assert.ok(codes.includes("STREAM_EXPIRED"));
});

test("39. LIVE stdio MCP SOLGUARD_VERIFY_X402_SPLIT_OR_STREAM hides allowMainnet and verifies split & stream E2E", async () => {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [MCP_SERVER_PATH],
  });
  const client = new Client({ name: "solguard-split-stream-test", version: "1.3.0" });
  try {
    await client.connect(transport);
    const { tools } = await client.listTools();
    assert.equal(tools.length, 7);
    const tool = tools.find((t) => t.name === "SOLGUARD_VERIFY_X402_SPLIT_OR_STREAM");
    assert.ok(tool, "SOLGUARD_VERIFY_X402_SPLIT_OR_STREAM must be registered");
    assert.equal("allowMainnet" in (tool.inputSchema?.properties || {}), false);

    const passRes = await client.callTool({
      name: "SOLGUARD_VERIFY_X402_SPLIT_OR_STREAM",
      arguments: {
        mode: "split",
        network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
        payer: PAYER,
        payTo: PRIMARY_PAYTO,
        asset: DEVNET_USDC,
        amount: "5000000",
        splits: [{ payTo: FEE_PAYTO, amount: "1000000", label: "partner-share" }],
      },
    });
    const passJson = JSON.parse(passRes.content[0].text);
    assert.equal(passJson.decision, "PASS");
    assert.equal(passJson.exactTotalMatch, true);
    assert.equal(verifyX402SplitStreamReceiptHash(passJson).valid, true);

    const streamAtk = await client.callTool({
      name: "SOLGUARD_VERIFY_X402_SPLIT_OR_STREAM",
      arguments: {
        mode: "stream",
        streamId: "mcp-stream-09",
        chunkIndex: 1,
        lastChunkIndex: 1,
        chunkDurationSec: 20,
        network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
        payer: PAYER,
        payTo: PRIMARY_PAYTO,
        asset: DEVNET_USDC,
        amount: "400000",
      },
    });
    const streamJson = JSON.parse(streamAtk.content[0].text);
    assert.equal(streamJson.decision, "BLOCK");
    assert.ok(streamJson.violations.some((v) => v.code === "STREAM_CHUNK_REPLAY_OR_OUT_OF_ORDER"));
  } finally {
    await client.close();
  }
});

test("40. Receipt tamper detection invalidates modified split payout amounts", () => {
  const res = verifyX402SplitPayouts({
    network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    payer: PAYER,
    payTo: PRIMARY_PAYTO,
    asset: DEVNET_USDC,
    amount: "5000000",
    splits: [{ payTo: FEE_PAYTO, amount: "1000000" }],
  });
  assert.equal(verifyX402SplitStreamReceiptHash(res).valid, true);
  const tampered = { ...res, primaryAtomic: "4500000" };
  assert.equal(verifyX402SplitStreamReceiptHash(tampered).valid, false);
});

test("41. Server-side streamStore is authoritative and resists caller lastChunkIndex/priorStreamSpendUsd downgrade", async () => {
  const store = new InMemoryStreamBudgetStore();
  const c0 = await SolGuardPlugin.methods.solguardVerifyX402SplitOrStream(
    { streamStore: store },
    {
      mode: "stream",
      streamId: "auth-stream-41",
      chunkIndex: 0,
      chunkDurationSec: 30,
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      payer: PAYER,
      payTo: PRIMARY_PAYTO,
      asset: DEVNET_USDC,
      amount: "900000",
      assetDecimals: 6,
    },
  );
  assert.equal(c0.decision, "PASS");

  // Attacker attempts to downgrade state via untrusted payload fields
  const spoofReplay = await SolGuardPlugin.methods.solguardVerifyX402SplitOrStream(
    { streamStore: store },
    {
      mode: "stream",
      streamId: "auth-stream-41",
      chunkIndex: 0,
      lastChunkIndex: -1,
      priorStreamSpendUsd: 0,
      chunkDurationSec: 30,
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      payer: PAYER,
      payTo: PRIMARY_PAYTO,
      asset: DEVNET_USDC,
      amount: "900000",
      assetDecimals: 6,
    },
  );
  assert.equal(spoofReplay.decision, "BLOCK");
  assert.ok(spoofReplay.violations.some((v) => v.code === "STREAM_CHUNK_REPLAY_OR_OUT_OF_ORDER"));
  assert.equal(store.getState("auth-stream-41").cumulativeUsd, 0.9);
});

test("42. Split payout guard decodes base64 PAYMENT-REQUIRED header with extra.splits", () => {
  const hdr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      payer: PAYER,
      accepts: [
        {
          scheme: "exact",
          network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
          amount: "5000000",
          asset: DEVNET_USDC,
          assetDecimals: 6,
          payTo: PRIMARY_PAYTO,
          extra: {
            splits: [{ payTo: FEE_PAYTO, amount: "1000000", label: "header-split" }],
          },
        },
      ],
    }),
    "utf8",
  ).toString("base64");
  const res = verifyX402SplitPayouts(hdr, { allowedPayTo: [PRIMARY_PAYTO, FEE_PAYTO] });
  assert.equal(res.decision, "PASS");
  assert.equal(res.exactTotalMatch, true);
  assert.equal(res.primaryAtomic, "4000000");
  assert.equal(res.splitsAtomic, "1000000");
});
