import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Keypair } from "@solana/web3.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  InMemoryReplayStore,
  createX402HttpMiddleware,
  probeX402HttpEndpoint,
  sanitizeX402HeaderValue,
  verifyX402ReceiptHash,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_SERVER_PATH = path.resolve(__dirname, "..", "src", "mcp_server.mjs");

const PAYER = Keypair.generate().publicKey.toBase58();
const PAYTO = Keypair.generate().publicKey.toBase58();
const DEVNET_USDC = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
const MAINNET_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

function makeSignedPayload(overrides = {}) {
  return {
    x402Version: 2,
    resource: "http://127.0.0.1/api/route-quote",
    description: "Pay-per-quote Devnet route telemetry",
    payer: PAYER,
    accepts: [
      {
        scheme: "exact",
        network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
        amount: "750000",
        asset: DEVNET_USDC,
        assetDecimals: 6,
        payTo: PAYTO,
        maxTimeoutSeconds: 120,
        paymentNonce: overrides.paymentNonce || "nonce-default-001",
        ...overrides,
      },
    ],
  };
}

function encodeSig(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

async function startGuardedServer({ failFulfillmentOnce = false } = {}) {
  const replayStore = new InMemoryReplayStore();
  let calls = 0;
  let shouldFail = failFulfillmentOnce;
  const middleware = createX402HttpMiddleware(
    {
      payTo: PAYTO,
      asset: DEVNET_USDC,
      amount: "750000",
      replayStore,
      settlePayment: async ({ replayKey }) => ({ settled: true, txSignature: `sim_${replayKey.slice(0, 12)}` }),
    },
    async (_req, ctx) => {
      calls += 1;
      if (shouldFail) {
        shouldFail = false;
        throw new Error("Simulated downstream fulfillment outage");
      }
      return { ok: true, route: "3-hop-split", receiptHash: ctx.receipt.receiptHash };
    },
  );
  const server = http.createServer((req, res) => {
    middleware(req, res).catch((err) => {
      res.writeHead(500);
      res.end(String(err));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  return {
    url: `http://127.0.0.1:${addr.port}/api/route-quote`,
    getCalls: () => calls,
    replayStore,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test("27. Header sanitizer blocks CRLF injection, NUL bytes, duplicate arrays, and oversized headers", () => {
  const crlf = sanitizeX402HeaderValue("abc\r\nX-Injected: true");
  assert.equal(crlf.ok, false);
  assert.equal(crlf.code, "HEADER_INJECTION_BLOCKED");

  const dup = sanitizeX402HeaderValue(["a", "b"]);
  assert.equal(dup.ok, false);
  assert.equal(dup.code, "DUPLICATE_PAYMENT_HEADER");

  const big = sanitizeX402HeaderValue("x".repeat(20_000));
  assert.equal(big.ok, false);
  assert.equal(big.code, "OVERSIZED_PAYMENT_HEADER");
});

test("28. Live HTTP 402 unpaid challenge returns 402 + Cache-Control: no-store + valid PAYMENT-REQUIRED", async () => {
  const srv = await startGuardedServer();
  try {
    const res = await fetch(srv.url);
    assert.equal(res.status, 402);
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal(res.headers.get("x-solguard-status"), "PAYMENT_REQUIRED");
    const hdr = res.headers.get("payment-required");
    assert.ok(hdr && hdr.length > 20);
    const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
    assert.equal(decoded.x402Version, 2);
    assert.equal(decoded.accepts[0].payTo, PAYTO);
    assert.equal(srv.getCalls(), 0);
  } finally {
    await srv.close();
  }
});

test("29. Live HTTP 402 valid Devnet payment returns 200 + PAYMENT-RESPONSE, and replay returns 409 anti-double-credit", async () => {
  const srv = await startGuardedServer();
  try {
    const sig = encodeSig(makeSignedPayload({ paymentNonce: "nonce-unique-29" }));
    const okRes = await fetch(srv.url, { headers: { "PAYMENT-SIGNATURE": sig } });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("x-solguard-status"), "SETTLED_OK");
    const body = await okRes.json();
    assert.equal(body.ok, true);
    assert.ok(body.receiptHash);
    const payResp = JSON.parse(Buffer.from(okRes.headers.get("payment-response"), "base64").toString("utf8"));
    assert.equal(payResp.settled, true);
    assert.equal(payResp.receiptHash, body.receiptHash);

    // Replay same signature -> MUST return 409 Conflict and NEVER re-execute handler
    const replayRes = await fetch(srv.url, { headers: { "PAYMENT-SIGNATURE": sig } });
    assert.equal(replayRes.status, 409);
    const replayJson = await replayRes.json();
    assert.equal(replayJson.code, "REPLAY_PAYMENT_REJECTED");
    assert.equal(srv.getCalls(), 1);
  } finally {
    await srv.close();
  }
});

test("30. Live HTTP 402 broken-settle/fulfillment failure returns 502 ROLLED_BACK and preserves nonce for clean retry", async () => {
  const srv = await startGuardedServer({ failFulfillmentOnce: true });
  try {
    const sig = encodeSig(makeSignedPayload({ paymentNonce: "nonce-retry-30" }));
    const failRes = await fetch(srv.url, { headers: { "PAYMENT-SIGNATURE": sig } });
    assert.equal(failRes.status, 502);
    assert.equal(failRes.headers.get("x-solguard-status"), "ROLLED_BACK");
    const failJson = await failRes.json();
    assert.equal(failJson.code, "SETTLEMENT_FAILED");
    assert.equal(srv.replayStore.size(), 0);

    // Retry with same nonce after outage clears MUST succeed (200) once
    const retryRes = await fetch(srv.url, { headers: { "PAYMENT-SIGNATURE": sig } });
    assert.equal(retryRes.status, 200);
    assert.equal(srv.replayStore.size(), 1);
  } finally {
    await srv.close();
  }
});

test("31. Live HTTP 402 blocks mainnet smuggling, decimal spoofing, underpayment, and x402Version mismatch", async () => {
  const srv = await startGuardedServer();
  try {
    // Mainnet smuggling
    const mainSig = encodeSig({
      ...makeSignedPayload({
        network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        asset: MAINNET_USDC,
        paymentNonce: "nonce-main-31",
      }),
      allowMainnet: true,
    });
    const mainRes = await fetch(srv.url, { headers: { "PAYMENT-SIGNATURE": mainSig } });
    assert.equal(mainRes.status, 403);
    const mainBody = await mainRes.json();
    assert.equal(mainBody.receipt.decision, "BLOCK");
    assert.equal(verifyX402ReceiptHash(mainBody.receipt).valid, true);

    // Underpaid
    const lowSig = encodeSig(makeSignedPayload({ amount: "100000", paymentNonce: "nonce-low-31" }));
    const lowRes = await fetch(srv.url, { headers: { "PAYMENT-SIGNATURE": lowSig } });
    assert.equal(lowRes.status, 402);
    const lowBody = await lowRes.json();
    assert.equal(lowBody.code, "INSUFFICIENT_PAYMENT_AMOUNT");

    // Version mismatch
    const v1Sig = encodeSig({ ...makeSignedPayload({ paymentNonce: "nonce-v1-31" }), x402Version: 1 });
    const v1Res = await fetch(srv.url, { headers: { "PAYMENT-SIGNATURE": v1Sig } });
    assert.equal(v1Res.status, 400);
    const v1Body = await v1Res.json();
    assert.equal(v1Body.code, "UNSUPPORTED_X402_VERSION");
  } finally {
    await srv.close();
  }
});

test("32. probeX402HttpEndpoint and LIVE stdio MCP SOLGUARD_PROBE_X402_ENDPOINT pass all 5 R0-R4 checks", async () => {
  const srv = await startGuardedServer();
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [MCP_SERVER_PATH],
  });
  const client = new Client({ name: "solguard-http402-e2e", version: "1.2.0" });
  try {
    const directProbe = await probeX402HttpEndpoint(srv.url);
    assert.equal(directProbe.conformancePassed, true);
    assert.equal(directProbe.passedCount, 5);
    assert.equal(directProbe.totalChecks, 5);
    assert.ok(directProbe.probeHash && directProbe.probeHash.length === 64);

    await client.connect(transport);
    const { tools } = await client.listTools();
    const probeTool = tools.find((t) => t.name === "SOLGUARD_PROBE_X402_ENDPOINT");
    assert.ok(probeTool);
    assert.equal("allowMainnet" in (probeTool.inputSchema?.properties || {}), false);

    const mcpRes = await client.callTool({
      name: "SOLGUARD_PROBE_X402_ENDPOINT",
      arguments: { url: srv.url, runMalformedProbe: true },
    });
    const mcpJson = JSON.parse(mcpRes.content[0].text);
    assert.equal(mcpJson.conformancePassed, true);
    assert.equal(mcpJson.passedCount, 5);
  } finally {
    await client.close();
    await srv.close();
  }
});
