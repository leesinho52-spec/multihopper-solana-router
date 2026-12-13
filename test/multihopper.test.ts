import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { after, before, describe, test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  Connection,
  Keypair,
  SystemProgram,
  Transaction,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";
import {
  MultiHopperApiError,
  MultiHopperClient,
  MultiHopperPlugin,
  MultiHopperRouter,
  SOLANA_TOKENS,
  SUPPORTED_TOKEN_SYMBOLS,
  assertFreshQuote,
  buildDefaultGuardPolicy,
  computeTrmAndSolBudget,
  createKeypairWallet,
  createMultiHopperMcpServer,
  createPerturbedPools,
  createSeededRng,
  planOptimalMultiHopRoute,
  signPreparedBase64Tx,
  usdToBaseUnits,
  validateTransferPolicy,
  verifyMultiHopperWebhook,
  type SolanaAgentKitLike,
  type SupportedTokenSymbol,
} from "../src/index.js";

const USDC_MINT = SOLANA_TOKENS.USDC.mint;
const SOL_MINT = SOLANA_TOKENS.SOL.mint;

const senderKp = Keypair.generate();
const recipientKp = Keypair.generate();
const recipient2Kp = Keypair.generate();
const ephemeralKp = Keypair.generate();
const dummyBlockhash = Keypair.generate().publicKey.toBase58();

let mockServer: http.Server;
let mockBaseUrl: string;
const recordedCalls: Array<{ method: string; url: string; headers: http.IncomingHttpHeaders; body: unknown }> = [];
let resumeMode = false;
let includeDispersion = false;
let pollCounter = 0;
let pollsUntilComplete = 1;

function buildSampleV0(includeEphemeralSigner = false): string {
  const instructions = [
    SystemProgram.transfer({
      fromPubkey: senderKp.publicKey,
      toPubkey: includeEphemeralSigner ? ephemeralKp.publicKey : recipientKp.publicKey,
      lamports: 1_000,
    }),
  ];
  if (includeEphemeralSigner) {
    instructions.push(
      SystemProgram.transfer({
        fromPubkey: ephemeralKp.publicKey,
        toPubkey: recipientKp.publicKey,
        lamports: 500,
      }),
    );
  }
  const msg = new TransactionMessage({
    payerKey: senderKp.publicKey,
    recentBlockhash: dummyBlockhash,
    instructions,
  }).compileToV0Message();
  const vtx = new VersionedTransaction(msg);
  if (includeEphemeralSigner) {
    vtx.sign([ephemeralKp]);
  }
  return Buffer.from(vtx.serialize()).toString("base64");
}

function buildSampleLegacy(): string {
  const tx = new Transaction({
    feePayer: senderKp.publicKey,
    recentBlockhash: dummyBlockhash,
  }).add(
    SystemProgram.transfer({
      fromPubkey: senderKp.publicKey,
      toPubkey: recipientKp.publicKey,
      lamports: 1_000,
    }),
  );
  return Buffer.from(tx.serialize({ requireAllSignatures: false })).toString("base64");
}

before(async () => {
  mockServer = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const raw = Buffer.concat(chunks).toString("utf8");
    const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
    recordedCalls.push({
      method: req.method ?? "GET",
      url: req.url ?? "",
      headers: req.headers,
      body,
    });

    res.setHeader("Content-Type", "application/json");
    if (req.url === "/api/v1/transfers/estimate" && req.method === "POST") {
      res.end(
        JSON.stringify({
          tier: "standard",
          percentFeeBps: 50,
          totalFlatFeeLamports: 42_000,
          usdEquivalent: 250.0,
        }),
      );
      return;
    }
    if (req.url === "/api/v1/hop-library" && req.method === "GET") {
      res.end(
        JSON.stringify({
          hops: [
            {
              id: "hop-1",
              label: "Vetted Hop A",
              wallet: recipient2Kp.publicKey.toBase58(),
              tier: "standard",
              verified: true,
            },
          ],
        }),
      );
      return;
    }
    if (req.url === "/api/v1/route-templates" && req.method === "GET") {
      res.end(
        JSON.stringify({
          templates: [
            {
              id: "tpl-1",
              name: "Treasury 3-Hop",
              hops: [{ wallet: recipient2Kp.publicKey.toBase58(), waitSeconds: 15 }],
              createdAt: "2026-12-08T00:00:00Z",
            },
          ],
        }),
      );
      return;
    }
    if (req.url === "/api/v1/route-templates" && req.method === "POST") {
      res.end(
        JSON.stringify({
          template: {
            id: "tpl-created",
            name: body.name,
            hops: body.hops,
            createdAt: "2026-12-08T00:00:00Z",
          },
        }),
      );
      return;
    }
    if (req.url === "/api/v1/usage" && req.method === "GET") {
      res.end(JSON.stringify({ volumeUsd: 125000, transferCount: 48, tier: "pro" }));
      return;
    }
    if (req.url === "/api/v1/transfers" && req.method === "GET") {
      res.end(JSON.stringify({ transfers: [{ id: 42, status: "completed", hops: 3, completedHops: 3 }] }));
      return;
    }
    if (req.url === "/api/v1/transfers" && req.method === "POST") {
      res.end(JSON.stringify({ transfer: { id: 42, status: "awaiting_preparation" } }));
      return;
    }
    if (req.url === "/api/v1/transfers/42/prepare" && req.method === "POST") {
      res.end(
        JSON.stringify({
          transfer: { id: 42, status: "awaiting_signature" },
          preparedTxs: {
            keeperFundingTx: resumeMode ? null : buildSampleV0(false),
            routeInitTxs: [{ base64: buildSampleV0(true) }],
            orchestratorInitTx: resumeMode ? null : buildSampleLegacy(),
            sessionInitTxs: [buildSampleV0(false)],
            dispersionInitTxs: includeDispersion ? [buildSampleV0(false)] : [],
            recentBlockhash: dummyBlockhash,
            lastValidBlockHeight: 289043200,
          },
        }),
      );
      return;
    }
    if (req.url === "/api/v1/transfers/42/confirm-broadcast" && req.method === "POST") {
      const hasRemaining = Array.isArray(body.routeInitSignatures) && body.routeInitSignatures.length > 0;
      res.end(JSON.stringify({ transfer: { id: 42, status: hasRemaining ? "processing" : "funding_confirmed" } }));
      return;
    }
    if (req.url === "/api/v1/transfers/42" && req.method === "GET") {
      pollCounter++;
      const status = pollCounter >= pollsUntilComplete ? "completed" : "processing";
      res.end(
        JSON.stringify({
          transfer: { id: 42, status, hops: 3, completedHops: status === "completed" ? 3 : 1 },
        }),
      );
      return;
    }
    if (req.url === "/api/v1/transfers/500-text" && req.method === "GET") {
      res.statusCode = 502;
      res.setHeader("Content-Type", "text/plain");
      res.end("Bad Gateway Upstream");
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: { code: "NOT_FOUND", message: `Unknown route ${req.url}` } }));
  });
  await new Promise<void>((resolve) => mockServer.listen(0, "127.0.0.1", resolve));
  const port = (mockServer.address() as { port: number }).port;
  mockBaseUrl = `http://127.0.0.1:${port}`;
});

after(() => {
  mockServer.close();
});

describe("Guards & Deterministic Policy Controller", () => {
  test("enforces mainnet opt-in, empty key rejection, and mh_test_ vs mh_live_ prefix isolation", () => {
    assert.throws(
      () => new MultiHopperClient({ apiKey: "   ", network: "devnet" }),
      /API key is required/,
    );
    assert.throws(
      () => new MultiHopperClient({ apiKey: "mh_live_example_123", network: "mainnet", allowMainnet: false }),
      /Mainnet MultiHopper routing is blocked/,
    );
    assert.throws(
      () => new MultiHopperClient({ apiKey: "mh_test_example_123", network: "mainnet", allowMainnet: true }),
      /requires an mh_live_ API key/,
    );
    assert.throws(
      () => new MultiHopperClient({ apiKey: "mh_live_example_123", network: "devnet" }),
      /Refusing to send an mh_live_ production key to the devnet/,
    );

    const devClient = new MultiHopperClient({ apiKey: "mh_test_example_ok", network: "devnet" });
    assert.equal(devClient.network, "devnet");
    assert.equal(devClient.baseUrl, "https://devnet.multihopper.com");

    const mainClient = new MultiHopperClient({
      apiKey: "mh_live_example_ok",
      network: "mainnet",
      allowMainnet: true,
    });
    assert.equal(mainClient.network, "mainnet");
    assert.equal(mainClient.baseUrl, "https://multihopper.com");
  });

  test("validates Solana base58 addresses and positive integer amountRaw strings", () => {
    const policy = buildDefaultGuardPolicy("devnet");
    const baseReq = {
      tokenMint: USDC_MINT,
      amountRaw: "1000000",
      amountTokens: "1.0",
      tokenDecimals: 6,
      tokenSymbol: "USDC",
      sourceOwner: senderKp.publicKey.toBase58(),
      recipientWallet: recipientKp.publicKey.toBase58(),
      hops: 3,
    };

    assert.throws(() => validateTransferPolicy({ ...baseReq, tokenMint: "not-base58!!!" }, policy), /tokenMint/);
    assert.throws(() => validateTransferPolicy({ ...baseReq, sourceOwner: "invalid" }, policy), /sourceOwner/);
    assert.throws(() => validateTransferPolicy({ ...baseReq, recipientWallet: "bad-key" }, policy), /recipientWallet/);

    for (const badAmount of ["0", "-500", "1.25", "01000", "abc"]) {
      assert.throws(() => validateTransferPolicy({ ...baseReq, amountRaw: badAmount }, policy), /amountRaw/);
    }
  });

  test("enforces mutually exclusive recipientWallet vs destinations[], 20-dest max, and exact 10000 bps sum", () => {
    const policy = buildDefaultGuardPolicy("mainnet", { allowMainnet: true });
    const baseReq = {
      tokenMint: USDC_MINT,
      amountRaw: "1000000",
      amountTokens: "1.0",
      tokenDecimals: 6,
      tokenSymbol: "USDC",
      sourceOwner: senderKp.publicKey.toBase58(),
      hops: 3,
    };

    assert.throws(() => validateTransferPolicy(baseReq, policy), /Either recipientWallet or at least one destination/);

    assert.throws(
      () =>
        validateTransferPolicy(
          {
            ...baseReq,
            recipientWallet: recipientKp.publicKey.toBase58(),
            destinations: [{ wallet: recipient2Kp.publicKey.toBase58(), shareBps: 10_000 }],
          },
          policy,
        ),
      /not both/,
    );

    assert.throws(
      () =>
        validateTransferPolicy(
          {
            ...baseReq,
            destinations: [
              { wallet: recipientKp.publicKey.toBase58(), shareBps: 5000 },
              { wallet: recipient2Kp.publicKey.toBase58(), shareBps: 4000 },
            ],
          },
          policy,
        ),
      /must sum to 10000 bps/,
    );

    assert.throws(
      () =>
        validateTransferPolicy(
          {
            ...baseReq,
            destinations: [{ wallet: recipientKp.publicKey.toBase58(), shareBps: 0 }],
          },
          policy,
        ),
      /must be a positive integer/,
    );

    const twentyOneDests = Array.from({ length: 21 }, () => ({
      wallet: Keypair.generate().publicKey.toBase58(),
      shareBps: 476,
    }));
    assert.throws(
      () => validateTransferPolicy({ ...baseReq, destinations: twentyOneDests }, policy),
      /exceeds limit of 20/,
    );

    const twentyValidDests = Array.from({ length: 20 }, () => ({
      wallet: Keypair.generate().publicKey.toBase58(),
      shareBps: 500,
    }));
    assert.doesNotThrow(() => validateTransferPolicy({ ...baseReq, destinations: twentyValidDests }, policy));
  });

  test("validates hop boundaries (1..64), custom route waitSeconds, and slippage ceiling (0..100 bps)", () => {
    const policy = buildDefaultGuardPolicy("mainnet", { allowMainnet: true });
    const baseReq = {
      tokenMint: USDC_MINT,
      amountRaw: "1000000",
      amountTokens: "1.0",
      tokenDecimals: 6,
      tokenSymbol: "USDC",
      sourceOwner: senderKp.publicKey.toBase58(),
      recipientWallet: recipientKp.publicKey.toBase58(),
    };

    assert.throws(() => validateTransferPolicy({ ...baseReq, hops: 0 }, policy), /between 1 and 64/);
    assert.throws(() => validateTransferPolicy({ ...baseReq, hops: 65 }, policy), /between 1 and 64/);
    assert.throws(() => validateTransferPolicy({ ...baseReq, hops: 2.5 }, policy), /between 1 and 64/);
    assert.doesNotThrow(() => validateTransferPolicy({ ...baseReq, hops: 1, slippageBps: 0 }, policy));
    assert.doesNotThrow(() => validateTransferPolicy({ ...baseReq, hops: 64, slippageBps: 100 }, policy));

    assert.throws(() => validateTransferPolicy({ ...baseReq, hops: 3, slippageBps: -1 }, policy), /slippageBps -1/);
    assert.throws(() => validateTransferPolicy({ ...baseReq, hops: 3, slippageBps: 101 }, policy), /slippageBps 101/);

    assert.throws(
      () =>
        validateTransferPolicy(
          {
            ...baseReq,
            route: [{ wallet: recipient2Kp.publicKey.toBase58(), waitSeconds: -5 }],
          },
          policy,
        ),
      /waitSeconds must be non-negative/,
    );
    assert.doesNotThrow(() =>
      validateTransferPolicy(
        {
          ...baseReq,
          route: [
            { wallet: recipient2Kp.publicKey.toBase58(), waitSeconds: 0 },
            { wallet: Keypair.generate().publicKey.toBase58(), waitSeconds: 30 },
          ],
        },
        policy,
      ),
    );
  });

  test("computes devnet vs mainnet TRM screening SOL budgets including >6h double-screen and fee/USD ceilings", () => {
    const mainnetPolicy = buildDefaultGuardPolicy("mainnet", { allowMainnet: true });
    const devnetPolicy = buildDefaultGuardPolicy("devnet");

    const devTrm = computeTrmAndSolBudget({
      estimate: { tier: "standard", percentFeeBps: 50, totalFlatFeeLamports: 42_000, usdEquivalent: 500 },
      hops: 4,
      destinationCount: 2,
      estimatedDurationHours: 2,
      policy: devnetPolicy,
    });
    assert.equal(devTrm.trmScreeningLamports, 0);
    assert.equal(devTrm.screenedWallets, 7);
    assert.equal(devTrm.doubleScreenLikely, false);
    assert.equal(devTrm.totalSolLamportsRequired, 292_000);

    const mainLongTrm = computeTrmAndSolBudget({
      estimate: { tier: "standard", percentFeeBps: 50, totalFlatFeeLamports: 42_000, usdEquivalent: 500 },
      hops: 4,
      destinationCount: 2,
      estimatedDurationHours: 8,
      policy: mainnetPolicy,
    });
    assert.equal(mainLongTrm.screenedWallets, 9);
    assert.equal(mainLongTrm.trmScreeningLamports, 18_000_000);
    assert.equal(mainLongTrm.doubleScreenLikely, true);
    assert.equal(mainLongTrm.totalSolRequired, "0.018292");

    assert.throws(
      () =>
        computeTrmAndSolBudget({
          estimate: { tier: "custom", percentFeeBps: 90, totalFlatFeeLamports: 42_000, usdEquivalent: 500 },
          hops: 3,
          destinationCount: 1,
          policy: mainnetPolicy,
        }),
      /exceeds policy ceiling 75 bps/,
    );

    assert.throws(
      () =>
        computeTrmAndSolBudget({
          estimate: { tier: "enterprise", percentFeeBps: 50, totalFlatFeeLamports: 42_000, usdEquivalent: 15_000 },
          hops: 3,
          destinationCount: 1,
          policy: mainnetPolicy,
        }),
      /exceeds cap \$10000/,
    );
  });

  test("verifies HMAC-SHA256 webhooks in constant time across valid, uppercase, missing, and tampered inputs", () => {
    const payload = JSON.stringify({ event: "transfer.completed", transferId: 42 });
    const secret = "whsec_example_webhook_secret";
    const goodSig = crypto.createHmac("sha256", secret).update(payload).digest("hex");

    assert.equal(verifyMultiHopperWebhook(payload, goodSig, secret), true);
    assert.equal(verifyMultiHopperWebhook(Buffer.from(payload), `  ${goodSig.toUpperCase()}  `, secret), true);
    assert.equal(verifyMultiHopperWebhook(payload, "0".repeat(64), secret), false);
    assert.equal(verifyMultiHopperWebhook(payload, "short_sig", secret), false);
    assert.equal(verifyMultiHopperWebhook(payload, undefined, secret), false);
    assert.equal(verifyMultiHopperWebhook(payload, goodSig, ""), false);
    assert.equal(verifyMultiHopperWebhook(`${payload} `, goodSig, secret), false);
  });
});

describe("Multi-Hop Split Route Optimizer", () => {
  test("plans deterministic Direct vs 2-Hop vs 3-Hop Split routes across thin and deep Solana pairs", () => {
    const planA = planOptimalMultiHopRoute({
      inputToken: "BONK",
      outputToken: "mSOL",
      amountUsd: 3500,
      maxSlippageBps: 100,
    });
    const planB = planOptimalMultiHopRoute({
      inputToken: "BONK",
      outputToken: "mSOL",
      amountUsd: 3500,
      maxSlippageBps: 100,
    });

    assert.equal(planA.threeHopSplit.totalShareBps, 10_000);
    assert.equal(planA.direct.withinSlippageGuard, false, "direct BONK->mSOL $3500 should exceed 100 bps guard");
    assert.equal(planA.threeHopSplit.withinSlippageGuard, true, "3-hop split should rescue route under 100 bps");
    assert.ok(planA.threeHopSplit.effectiveSlippageBps < planA.twoHop.effectiveSlippageBps);
    assert.ok(planA.threeHopSplit.effectiveSlippageBps < planA.direct.effectiveSlippageBps);
    assert.ok(planA.usdSavedVsDirect > 50);

    // Determinism check (ignoring wall-clock latency field)
    assert.deepEqual(planA.threeHopSplit, planB.threeHopSplit);
    assert.equal(planA.slippageSavedVsDirectBps, planB.slippageSavedVsDirectBps);
  });

  test("guarantees 10000 bps split invariant and non-degradation across 100 seeded scenarios", () => {
    const rng = createSeededRng(20261208);
    const tiers = [500, 1500, 3500, 6000, 9000];
    let scenarioCount = 0;

    for (const src of SUPPORTED_TOKEN_SYMBOLS) {
      for (const dst of SUPPORTED_TOKEN_SYMBOLS) {
        if (src === dst) continue;
        for (const amountUsd of tiers) {
          const pools = createPerturbedPools(rng, 0.15);
          const plan = planOptimalMultiHopRoute({
            inputToken: src,
            outputToken: dst,
            amountUsd,
            maxSlippageBps: 100,
            pools,
          });
          assert.equal(plan.threeHopSplit.totalShareBps, 10_000);
          assert.ok(plan.threeHopSplit.legs.length >= 1 && plan.threeHopSplit.legs.length <= 3);
          assert.ok(plan.threeHopSplit.effectiveSlippageBps <= plan.direct.effectiveSlippageBps + 0.01);
          scenarioCount++;
        }
      }
    }
    assert.equal(scenarioCount, 100);
  });

  test("rejects identical tokens, unsupported tokens, and non-positive USD sizes", () => {
    assert.throws(
      () => planOptimalMultiHopRoute({ inputToken: "SOL", outputToken: "SOL", amountUsd: 1000 }),
      /must differ/,
    );
    assert.throws(
      () =>
        planOptimalMultiHopRoute({
          inputToken: "UNKNOWN" as SupportedTokenSymbol,
          outputToken: "USDC",
          amountUsd: 1000,
        }),
      /Unsupported token pair/,
    );
    assert.throws(
      () => planOptimalMultiHopRoute({ inputToken: "SOL", outputToken: "USDC", amountUsd: 0 }),
      /positive finite number/,
    );
    assert.throws(
      () => planOptimalMultiHopRoute({ inputToken: "SOL", outputToken: "USDC", amountUsd: Number.NaN }),
      /positive finite number/,
    );
  });

  test("converts USD amounts to positive integer base-unit strings across all 5 token decimals", () => {
    for (const sym of SUPPORTED_TOKEN_SYMBOLS) {
      const token = SOLANA_TOKENS[sym];
      const { amountRaw, amountTokens } = usdToBaseUnits(100, token);
      assert.match(amountRaw, /^[1-9]\d*$/);
      assert.ok(Number(amountTokens) > 0);
    }
  });
});

describe("MultiHopper REST Client", () => {
  test("attaches UUID Idempotency-Key on mutating requests and omits it on GET requests", async () => {
    recordedCalls.length = 0;
    const client = new MultiHopperClient({
      apiKey: "mh_test_example_client",
      network: "devnet",
      baseUrl: mockBaseUrl,
    });

    await client.getHopLibrary();
    await client.listTransfers();
    await client.listRouteTemplates();
    await client.getUsage();
    const tplRes = await client.createRouteTemplate("Bot Split", [
      { wallet: recipient2Kp.publicKey.toBase58(), waitSeconds: 10 },
    ]);

    assert.equal(tplRes.template.id, "tpl-created");
    const getCalls = recordedCalls.filter((c) => c.method === "GET");
    assert.equal(getCalls.length, 4);
    for (const call of getCalls) {
      assert.equal(call.headers["idempotency-key"], undefined);
      assert.equal(call.headers["x-api-key"], "mh_test_example_client");
    }

    const postTpl = recordedCalls.find((c) => c.url === "/api/v1/route-templates" && c.method === "POST");
    assert.ok(postTpl?.headers["idempotency-key"], "POST /route-templates must send Idempotency-Key");
  });

  test("throws structured MultiHopperApiError on HTTP 404 JSON and 502 plain-text responses", async () => {
    const client = new MultiHopperClient({
      apiKey: "mh_test_example_errors",
      network: "devnet",
      baseUrl: mockBaseUrl,
    });

    await assert.rejects(
      () => client.getTransfer("nonexistent"),
      (err: unknown) => {
        assert.ok(err instanceof MultiHopperApiError);
        assert.equal(err.status, 404);
        assert.equal(err.code, "NOT_FOUND");
        return true;
      },
    );

    await assert.rejects(
      () => client.getTransfer("500-text"),
      (err: unknown) => {
        assert.ok(err instanceof MultiHopperApiError);
        assert.equal(err.status, 502);
        assert.equal(err.code, "HTTP_502");
        return true;
      },
    );
  });
});

describe("Transaction Signer & Two-Phase Broadcast Router", () => {
  test("preserves server ephemeral signatures on VersionedTransaction and partial-signs legacy orchestratorInitTx", async () => {
    const wallet = createKeypairWallet(senderKp);
    const preSignedV0 = buildSampleV0(true);
    const { rawBytes: v0Bytes } = await signPreparedBase64Tx(preSignedV0, wallet, "versioned");
    const decodedV0 = VersionedTransaction.deserialize(v0Bytes);

    assert.equal(decodedV0.signatures.length, 2);
    assert.equal(decodedV0.signatures[0].some((b) => b !== 0), true, "wallet signature must be populated");
    assert.equal(decodedV0.signatures[1].some((b) => b !== 0), true, "server ephemeral pre-signature must be preserved");

    const legacyB64 = buildSampleLegacy();
    const { rawBytes: legacyBytes } = await signPreparedBase64Tx(legacyB64, wallet, "legacy");
    const decodedLegacy = Transaction.from(legacyBytes);
    assert.equal(decodedLegacy.signatures.length >= 1, true);
    assert.ok(decodedLegacy.signature && decodedLegacy.signature.some((b) => b !== 0));
  });

  test("rejects insufficient SOL balance before creating a transfer", async () => {
    recordedCalls.length = 0;
    const client = new MultiHopperClient({
      apiKey: "mh_test_example_balance",
      network: "devnet",
      baseUrl: mockBaseUrl,
    });
    const lowBalanceConn = {
      getBalance: async () => 10_000, // far below 292_000 lamports required
    } as unknown as Connection;
    const router = new MultiHopperRouter(client, lowBalanceConn, createKeypairWallet(senderKp));

    await assert.rejects(
      () =>
        router.execute(
          {
            tokenMint: USDC_MINT,
            amountRaw: "250000000",
            amountTokens: "250.0",
            tokenDecimals: 6,
            tokenSymbol: "USDC",
            sourceOwner: senderKp.publicKey.toBase58(),
            recipientWallet: recipientKp.publicKey.toBase58(),
            hops: 3,
          },
          { dryRun: false },
        ),
      /Insufficient SOL/,
    );
    assert.equal(recordedCalls.some((c) => c.url === "/api/v1/transfers"), false);
  });

  test("executes dry-run cleanly without invoking POST /transfers", async () => {
    recordedCalls.length = 0;
    const client = new MultiHopperClient({
      apiKey: "mh_test_example_dry",
      network: "devnet",
      baseUrl: mockBaseUrl,
    });
    const router = new MultiHopperRouter(client, new Connection("https://api.devnet.solana.com"), createKeypairWallet(senderKp));

    const dry = await router.execute(
      {
        tokenMint: SOL_MINT,
        amountRaw: "1000000000",
        amountTokens: "1.0",
        tokenDecimals: 9,
        tokenSymbol: "SOL",
        sourceOwner: senderKp.publicKey.toBase58(),
        recipientWallet: recipientKp.publicKey.toBase58(),
        hops: 3,
      },
      { dryRun: true, skipWalletBalanceCheck: true },
    );

    assert.equal(dry.dryRun, true);
    assert.equal(dry.status, "dry_run_passed");
    assert.equal(recordedCalls.some((c) => c.url === "/api/v1/transfers"), false);
    assert.ok(dry.auditLog.some((line) => line.includes("[dry-run]")));
  });

  test("enforces two-phase keeperFundingTx ordering with dispersionInitTxs and multi-poll completion", async () => {
    recordedCalls.length = 0;
    resumeMode = false;
    includeDispersion = true;
    pollCounter = 0;
    pollsUntilComplete = 2;

    const client = new MultiHopperClient({
      apiKey: "mh_test_example_live",
      network: "devnet",
      baseUrl: mockBaseUrl,
    });
    const router = new MultiHopperRouter(client, new Connection("https://api.devnet.solana.com"), createKeypairWallet(senderKp));

    const stages: string[] = [];
    const liveSim = await router.execute(
      {
        tokenMint: USDC_MINT,
        amountRaw: "250000000",
        amountTokens: "250.0",
        tokenDecimals: 6,
        tokenSymbol: "USDC",
        sourceOwner: senderKp.publicKey.toBase58(),
        destinations: [
          { wallet: recipientKp.publicKey.toBase58(), shareBps: 7000 },
          { wallet: recipient2Kp.publicKey.toBase58(), shareBps: 3000 },
        ],
        hops: 3,
      },
      {
        dryRun: false,
        skipWalletBalanceCheck: true,
        maxPollAttempts: 3,
        pollIntervalMs: 5,
        broadcastSignedBase64: async (_b64, stage) => {
          stages.push(stage);
          return `sig_${stage}`;
        },
      },
    );

    assert.equal(liveSim.status, "completed");
    assert.deepEqual(stages, [
      "keeperFundingTx",
      "routeInitTxs[0]",
      "orchestratorInitTx",
      "sessionInitTxs[0]",
      "dispersionInitTxs[0]",
    ]);
    assert.deepEqual(liveSim.dispersionInitSignatures, ["sig_dispersionInitTxs[0]"]);

    const confirms = recordedCalls.filter((c) => c.url === "/api/v1/transfers/42/confirm-broadcast");
    assert.equal(confirms.length, 2, "must confirm keeperFundingTx first, then final route bundle");
    const firstBody = confirms[0].body as { keeperFundingSignature?: string; routeInitSignatures: string[] };
    assert.equal(firstBody.keeperFundingSignature, "sig_keeperFundingTx");
    assert.deepEqual(firstBody.routeInitSignatures, []);

    const getPolls = recordedCalls.filter((c) => c.url === "/api/v1/transfers/42" && c.method === "GET");
    assert.equal(getPolls.length, 2, "should poll until completed");

    includeDispersion = false;
    pollsUntilComplete = 1;
  });

  test("resumes interrupted routes by skipping null keeperFundingTx and null orchestratorInitTx", async () => {
    recordedCalls.length = 0;
    resumeMode = true;
    includeDispersion = false;
    pollCounter = 0;
    pollsUntilComplete = 1;

    const client = new MultiHopperClient({
      apiKey: "mh_test_example_resume",
      network: "devnet",
      baseUrl: mockBaseUrl,
    });
    const router = new MultiHopperRouter(client, new Connection("https://api.devnet.solana.com"), createKeypairWallet(senderKp));

    const stages: string[] = [];
    const resumed = await router.execute(
      {
        tokenMint: USDC_MINT,
        amountRaw: "250000000",
        amountTokens: "250.0",
        tokenDecimals: 6,
        tokenSymbol: "USDC",
        sourceOwner: senderKp.publicKey.toBase58(),
        recipientWallet: recipientKp.publicKey.toBase58(),
        hops: 3,
      },
      {
        dryRun: false,
        skipWalletBalanceCheck: true,
        broadcastSignedBase64: async (_b64, stage) => {
          stages.push(stage);
          return `sig_${stage}`;
        },
      },
    );

    assert.equal(resumed.status, "completed");
    assert.equal(resumed.keeperFundingSignature, undefined);
    assert.equal(resumed.orchestratorInitSignature, undefined);
    assert.deepEqual(stages, ["routeInitTxs[0]", "sessionInitTxs[0]"]);
    const resumeConfirms = recordedCalls.filter((c) => c.url === "/api/v1/transfers/42/confirm-broadcast");
    assert.equal(resumeConfirms.length, 1);

    resumeMode = false;
  });
});

describe("solana-agent-kit v2 Plugin & MCP Server", () => {
  test("registers all 6 plugin actions and exposes all 6 MCP tools via InMemoryTransport", async () => {
    assert.equal(MultiHopperPlugin.name, "multihopper");
    assert.equal(MultiHopperPlugin.actions.length, 6);

    const agent: SolanaAgentKitLike = {
      connection: { getBalance: async () => 50_000_000 } as unknown as Connection,
      wallet: createKeypairWallet(senderKp),
      config: {
        MULTIHOPPER_API_KEY: "mh_test_example_mcp",
        MULTIHOPPER_NETWORK: "devnet",
        MULTIHOPPER_BASE_URL: mockBaseUrl,
      },
    };

    const server = createMultiHopperMcpServer(agent);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    const mcpClient = new Client({ name: "multihopper-test", version: "1.0.0" });
    await mcpClient.connect(clientTransport);

    const listed = await mcpClient.listTools();
    const names = listed.tools.map((t) => t.name).sort();
    assert.deepEqual(names, [
      "MULTIHOPPER_ESTIMATE_ROUTE",
      "MULTIHOPPER_EXECUTE_ROUTE",
      "MULTIHOPPER_GET_HOP_LIBRARY",
      "MULTIHOPPER_GET_STATUS",
      "MULTIHOPPER_PLAN_OPTIMAL_ROUTE",
      "MULTIHOPPER_VERIFY_WEBHOOK",
    ]);
  });

  test("executes all 6 MCP tools end-to-end over InMemoryTransport", async () => {
    pollCounter = 0;
    pollsUntilComplete = 1;

    const agent: SolanaAgentKitLike = {
      connection: { getBalance: async () => 50_000_000 } as unknown as Connection,
      wallet: createKeypairWallet(senderKp),
      config: {
        MULTIHOPPER_API_KEY: "mh_test_example_mcp_e2e",
        MULTIHOPPER_NETWORK: "devnet",
        MULTIHOPPER_BASE_URL: mockBaseUrl,
      },
    };

    const server = createMultiHopperMcpServer(agent);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    const mcpClient = new Client({ name: "multihopper-e2e", version: "1.0.0" });
    await mcpClient.connect(clientTransport);

    const parseToolText = (res: unknown): Record<string, unknown> => {
      const typed = res as { isError?: boolean; content: Array<{ text: string }> };
      assert.equal(Boolean(typed.isError), false);
      return JSON.parse(typed.content[0].text) as Record<string, unknown>;
    };

    const planJson = parseToolText(
      await mcpClient.callTool({
        name: "MULTIHOPPER_PLAN_OPTIMAL_ROUTE",
        arguments: { inputToken: "BONK", outputToken: "mSOL", amountUsd: 3500, maxSlippageBps: 100 },
      }),
    );
    assert.equal(planJson.status, "success");

    const estJson = parseToolText(
      await mcpClient.callTool({
        name: "MULTIHOPPER_ESTIMATE_ROUTE",
        arguments: { tokenMint: SOL_MINT, amountRaw: "1000000000", tokenDecimals: 9, hops: 4 },
      }),
    );
    assert.equal(estJson.status, "success");

    const hopJson = parseToolText(
      await mcpClient.callTool({
        name: "MULTIHOPPER_GET_HOP_LIBRARY",
        arguments: { network: "devnet" },
      }),
    );
    assert.equal(hopJson.status, "success");
    assert.equal(Array.isArray(hopJson.hops), true);

    const routeJson = parseToolText(
      await mcpClient.callTool({
        name: "MULTIHOPPER_EXECUTE_ROUTE",
        arguments: {
          tokenMint: USDC_MINT,
          amountRaw: "250000000",
          amountTokens: "250.0",
          tokenDecimals: 6,
          tokenSymbol: "USDC",
          recipientWallet: recipientKp.publicKey.toBase58(),
          hops: 3,
          dryRun: true,
        },
      }),
    );
    assert.equal(routeJson.dryRun, true);
    assert.equal(routeJson.status, "dry_run_passed");

    const statusJson = parseToolText(
      await mcpClient.callTool({
        name: "MULTIHOPPER_GET_STATUS",
        arguments: { transferId: 42 },
      }),
    );
    assert.equal(statusJson.status, "success");

    const payload = JSON.stringify({ event: "transfer.completed", transferId: 42 });
    const secret = "whsec_example_mcp_secret";
    const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
    const webhookJson = parseToolText(
      await mcpClient.callTool({
        name: "MULTIHOPPER_VERIFY_WEBHOOK",
        arguments: { rawPayload: payload, signature: sig, secret },
      }),
    );
    assert.equal(webhookJson.valid, true);
  });

  test("returns structured MCP isError responses when policy or input validation fails", async () => {
    const agent: SolanaAgentKitLike = {
      connection: { getBalance: async () => 50_000_000 } as unknown as Connection,
      wallet: createKeypairWallet(senderKp),
      config: {
        MULTIHOPPER_API_KEY: "mh_test_example_guard",
        MULTIHOPPER_NETWORK: "devnet",
        MULTIHOPPER_BASE_URL: mockBaseUrl,
      },
    };

    const server = createMultiHopperMcpServer(agent);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    const mcpClient = new Client({ name: "multihopper-err", version: "1.0.0" });
    await mcpClient.connect(clientTransport);

    // Same token pair should return isError=true cleanly
    const samePairRes = (await mcpClient.callTool({
      name: "MULTIHOPPER_PLAN_OPTIMAL_ROUTE",
      arguments: { inputToken: "SOL", outputToken: "SOL", amountUsd: 1000 },
    })) as { isError?: boolean; content: Array<{ text: string }> };
    assert.equal(samePairRes.isError, true);
    assert.match(samePairRes.content[0].text, /must differ/);

    // Mainnet override without MULTIHOPPER_ALLOW_MAINNET must return isError=true
    const blockedMainnet = (await mcpClient.callTool({
      name: "MULTIHOPPER_GET_HOP_LIBRARY",
      arguments: { network: "mainnet" },
    })) as { isError?: boolean; content: Array<{ text: string }> };
    assert.equal(blockedMainnet.isError, true);
    assert.match(blockedMainnet.content[0].text, /Mainnet MultiHopper routing is blocked/);
  });

  test("resolves API keys from OTHER_API_KEYS.MULTIHOPPER_API_KEY via plugin methods", async () => {
    const agent: SolanaAgentKitLike = {
      connection: { getBalance: async () => 50_000_000 } as unknown as Connection,
      wallet: createKeypairWallet(senderKp),
      config: {
        OTHER_API_KEYS: { MULTIHOPPER_API_KEY: "mh_test_example_other_keys" },
        MULTIHOPPER_NETWORK: "devnet",
        MULTIHOPPER_BASE_URL: mockBaseUrl,
      },
    };

    const method = MultiHopperPlugin.methods.getMultiHopperHopLibrary as (
      a: SolanaAgentKitLike,
      i: Record<string, unknown>,
    ) => Promise<Record<string, unknown>>;
    const res = await method(agent, {});
    assert.equal(res.status, "success");
    assert.equal(Array.isArray(res.hops), true);
  });
});

describe("Hardening Edge Cases (Stale Quotes, Circular Transfers, Decimal Overflow, Sparse Routes, Retry/Timeout)", () => {
  test("rejects circular self-transfers, duplicate destination wallets, empty custom route, and invalid tokenDecimals", () => {
    const policy = buildDefaultGuardPolicy("mainnet", { allowMainnet: true });
    const baseReq = {
      tokenMint: USDC_MINT,
      amountRaw: "1000000",
      amountTokens: "1.0",
      tokenDecimals: 6,
      tokenSymbol: "USDC",
      sourceOwner: senderKp.publicKey.toBase58(),
      hops: 3,
    };

    assert.throws(
      () => validateTransferPolicy({ ...baseReq, recipientWallet: senderKp.publicKey.toBase58() }, policy),
      /Circular self-transfer rejected/,
    );
    assert.throws(
      () =>
        validateTransferPolicy(
          {
            ...baseReq,
            destinations: [
              { wallet: senderKp.publicKey.toBase58(), shareBps: 5000 },
              { wallet: recipientKp.publicKey.toBase58(), shareBps: 5000 },
            ],
          },
          policy,
        ),
      /Circular self-transfer rejected/,
    );
    assert.throws(
      () =>
        validateTransferPolicy(
          {
            ...baseReq,
            destinations: [
              { wallet: recipientKp.publicKey.toBase58(), shareBps: 6000 },
              { wallet: recipientKp.publicKey.toBase58(), shareBps: 4000 },
            ],
          },
          policy,
        ),
      /Duplicate destination wallet/,
    );
    assert.throws(
      () =>
        validateTransferPolicy(
          { ...baseReq, recipientWallet: recipientKp.publicKey.toBase58(), route: [] },
          policy,
        ),
      /Custom route cannot be empty/,
    );
    assert.throws(
      () =>
        validateTransferPolicy(
          { ...baseReq, recipientWallet: recipientKp.publicKey.toBase58(), tokenDecimals: 25 },
          policy,
        ),
      /tokenDecimals must be an integer/,
    );
  });

  test("rejects stale or expired quotes and negative/NaN fee estimates in TRM budget computation", () => {
    const policy = buildDefaultGuardPolicy("mainnet", { allowMainnet: true, maxQuoteAgeMs: 15_000 });
    const now = 1_765_300_000_000;

    assert.doesNotThrow(() =>
      assertFreshQuote(
        {
          tier: "standard",
          percentFeeBps: 50,
          totalFlatFeeLamports: 42_000,
          usdEquivalent: 250,
          quotedAtMs: now - 5_000,
          expiresAtMs: now + 10_000,
        },
        policy,
        now,
      ),
    );
    assert.throws(
      () =>
        assertFreshQuote(
          {
            tier: "standard",
            percentFeeBps: 50,
            totalFlatFeeLamports: 42_000,
            usdEquivalent: 250,
            quotedAtMs: now - 20_000,
          },
          policy,
          now,
        ),
      /Stale quote rejected/,
    );
    assert.throws(
      () =>
        assertFreshQuote(
          {
            tier: "standard",
            percentFeeBps: 50,
            totalFlatFeeLamports: 42_000,
            usdEquivalent: 250,
            expiresAtMs: now - 1,
          },
          policy,
          now,
        ),
      /Stale quote rejected: expired/,
    );
    assert.throws(
      () =>
        computeTrmAndSolBudget({
          estimate: { tier: "standard", percentFeeBps: -5, totalFlatFeeLamports: 42_000, usdEquivalent: 100 },
          hops: 3,
          destinationCount: 1,
          policy,
        }),
      /non-negative finite/,
    );
    assert.throws(
      () =>
        computeTrmAndSolBudget({
          estimate: { tier: "standard", percentFeeBps: 50, totalFlatFeeLamports: -10, usdEquivalent: 100 },
          hops: 3,
          destinationCount: 1,
          policy,
        }),
      /totalFlatFeeLamports/,
    );
    assert.throws(
      () =>
        computeTrmAndSolBudget({
          estimate: { tier: "standard", percentFeeBps: 50, totalFlatFeeLamports: 42_000, usdEquivalent: Number.NaN },
          hops: 3,
          destinationCount: 1,
          policy,
        }),
      /usdEquivalent/,
    );
  });

  test("converts institutional USD amounts to BigInt base units without MAX_SAFE_INTEGER overflow", () => {
    // $5,000,000 BONK at $0.000024 with 5 decimals = ~2.083e16 base units (> Number.MAX_SAFE_INTEGER 9.007e15)
    const huge = usdToBaseUnits(5_000_000, SOLANA_TOKENS.BONK);
    assert.match(huge.amountRaw, /^[1-9]\d*$/);
    assert.ok(BigInt(huge.amountRaw) > BigInt(Number.MAX_SAFE_INTEGER));

    // Tiny dust order floors safely to 1 base unit
    const dust = usdToBaseUnits(0.00000001, SOLANA_TOKENS.USDC);
    assert.equal(dust.amountRaw, "1");

    assert.throws(() => usdToBaseUnits(0, SOLANA_TOKENS.USDC), /positive finite/);
    assert.throws(() => usdToBaseUnits(-10, SOLANA_TOKENS.SOL), /positive finite/);
  });

  test("handles empty pools, disconnected graphs, invalid pool depth, and sparse graphs without crashing", () => {
    assert.throws(
      () => planOptimalMultiHopRoute({ inputToken: "SOL", outputToken: "USDC", amountUsd: 500, pools: [] }),
      /pools list is empty/,
    );
    assert.throws(
      () =>
        planOptimalMultiHopRoute({
          inputToken: "BONK",
          outputToken: "mSOL",
          amountUsd: 500,
          pools: [{ id: "only-sol-usdc", tokenA: "SOL", tokenB: "USDC", venue: "Orca", activeDepthUsd: 1_000_000, feeBps: 4 }],
        }),
      /No reachable liquidity route/,
    );
    assert.throws(
      () =>
        planOptimalMultiHopRoute({
          inputToken: "SOL",
          outputToken: "USDC",
          amountUsd: 500,
          pools: [{ id: "bad-depth", tokenA: "SOL", tokenB: "USDC", venue: "Orca", activeDepthUsd: 0, feeBps: 4 }],
        }),
      /activeDepthUsd must be positive/,
    );

    // Sparse graph: NO direct BONK-mSOL pool, only 2-hop via SOL and via USDC
    const sparsePools = [
      { id: "bonk-sol", tokenA: "BONK" as const, tokenB: "SOL" as const, venue: "Raydium", activeDepthUsd: 800_000, feeBps: 15 },
      { id: "sol-msol", tokenA: "SOL" as const, tokenB: "mSOL" as const, venue: "Meteora", activeDepthUsd: 2_000_000, feeBps: 2 },
      { id: "bonk-usdc", tokenA: "BONK" as const, tokenB: "USDC" as const, venue: "Orca", activeDepthUsd: 600_000, feeBps: 18 },
      { id: "usdc-msol", tokenA: "USDC" as const, tokenB: "mSOL" as const, venue: "Orca", activeDepthUsd: 500_000, feeBps: 10 },
    ];
    const sparsePlan = planOptimalMultiHopRoute({
      inputToken: "BONK",
      outputToken: "mSOL",
      amountUsd: 2000,
      maxSlippageBps: 100,
      pools: sparsePools,
    });
    assert.equal(sparsePlan.threeHopSplit.totalShareBps, 10_000);
    assert.ok(sparsePlan.threeHopSplit.legs.length >= 1);
    assert.ok(sparsePlan.threeHopSplit.effectiveSlippageBps <= sparsePlan.twoHop.effectiveSlippageBps + 0.01);
  });

  test("retries transient HTTP 503 responses while preserving the exact same Idempotency-Key", async () => {
    let attempts = 0;
    const seenKeys: string[] = [];
    const flakyFetch: typeof fetch = async (_url, init) => {
      attempts++;
      const headers = (init?.headers ?? {}) as Record<string, string>;
      if (headers["Idempotency-Key"]) seenKeys.push(headers["Idempotency-Key"]);
      if (attempts < 3) {
        return new Response(JSON.stringify({ error: { code: "OVERLOADED", message: "try again" } }), {
          status: 503,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ transfer: { id: 99, status: "awaiting_preparation" } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const client = new MultiHopperClient({
      apiKey: "mh_test_retry_idempotency",
      network: "devnet",
      baseUrl: "http://127.0.0.1:1",
      fetchImpl: flakyFetch,
      maxRetries: 2,
      retryBaseDelayMs: 5,
    });
    const res = await client.createTransfer({
      tokenMint: USDC_MINT,
      amountRaw: "1000000",
      amountTokens: "1.0",
      tokenDecimals: 6,
      tokenSymbol: "USDC",
      sourceOwner: senderKp.publicKey.toBase58(),
      recipientWallet: recipientKp.publicKey.toBase58(),
      hops: 3,
    });
    assert.equal(res.transfer.id, 99);
    assert.equal(attempts, 3);
    assert.equal(seenKeys.length, 3);
    assert.equal(new Set(seenKeys).size, 1, "Idempotency-Key must stay identical across retry attempts");
  });

  test("aborts hung HTTP requests cleanly with structured 408 REQUEST_TIMEOUT", async () => {
    const slowFetch: typeof fetch = (_url, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          const abortErr = new Error("Aborted");
          abortErr.name = "AbortError";
          reject(abortErr);
        });
      });

    const client = new MultiHopperClient({
      apiKey: "mh_test_timeout",
      network: "devnet",
      baseUrl: "http://127.0.0.1:1",
      fetchImpl: slowFetch,
      timeoutMs: 25,
      maxRetries: 0,
    });
    await assert.rejects(
      () => client.getUsage(),
      (err: unknown) => {
        assert.ok(err instanceof MultiHopperApiError);
        assert.equal(err.status, 408);
        assert.equal(err.code, "REQUEST_TIMEOUT");
        return true;
      },
    );
  });

  test("router rejects expired prepared blockhash and empty transaction bundles before signing", async () => {
    const client = new MultiHopperClient({
      apiKey: "mh_test_blockhash_guard",
      network: "devnet",
      baseUrl: mockBaseUrl,
    });
    const router = new MultiHopperRouter(client, new Connection("https://api.devnet.solana.com"), createKeypairWallet(senderKp));
    const req = {
      tokenMint: USDC_MINT,
      amountRaw: "250000000",
      amountTokens: "250.0",
      tokenDecimals: 6,
      tokenSymbol: "USDC",
      sourceOwner: senderKp.publicKey.toBase58(),
      recipientWallet: recipientKp.publicKey.toBase58(),
      hops: 3,
    };

    // Mock server returns lastValidBlockHeight: 289043200; passing currentBlockHeight > that must abort before signing
    let signedCount = 0;
    await assert.rejects(
      () =>
        router.execute(req, {
          dryRun: false,
          skipWalletBalanceCheck: true,
          currentBlockHeight: 289043250,
          broadcastSignedBase64: async () => {
            signedCount++;
            return "should_not_sign";
          },
        }),
      /blockhash expired/,
    );
    assert.equal(signedCount, 0);

    // Custom fetch returning empty preparedTxs bundle must also fail before broadcasting
    const emptyBundleFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/estimate")) {
        return new Response(
          JSON.stringify({ tier: "standard", percentFeeBps: 50, totalFlatFeeLamports: 42_000, usdEquivalent: 250 }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/transfers")) {
        return new Response(JSON.stringify({ transfer: { id: 77, status: "awaiting_preparation" } }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/prepare")) {
        return new Response(
          JSON.stringify({
            transfer: { id: 77, status: "awaiting_signature" },
            preparedTxs: {
              keeperFundingTx: null,
              routeInitTxs: [],
              orchestratorInitTx: null,
              sessionInitTxs: [],
              dispersionInitTxs: [],
              recentBlockhash: dummyBlockhash,
              lastValidBlockHeight: 289043200,
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    };

    const emptyClient = new MultiHopperClient({
      apiKey: "mh_test_empty_bundle",
      network: "devnet",
      baseUrl: "http://127.0.0.1:1",
      fetchImpl: emptyBundleFetch,
      maxRetries: 0,
    });
    const emptyRouter = new MultiHopperRouter(emptyClient, new Connection("https://api.devnet.solana.com"), createKeypairWallet(senderKp));
    await assert.rejects(
      () => emptyRouter.execute(req, { dryRun: false, skipWalletBalanceCheck: true }),
      /empty transaction bundle/,
    );
  });
});
