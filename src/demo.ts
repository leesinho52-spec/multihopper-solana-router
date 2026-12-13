import { Connection, Keypair, SystemProgram, Transaction, TransactionMessage, VersionedTransaction } from "@solana/web3.js";
import http from "node:http";
import { MultiHopperClient } from "./client.js";
import { planOptimalMultiHopRoute } from "./optimizer.js";
import { MultiHopperPlugin } from "./plugin.js";
import { MultiHopperRouter, createKeypairWallet } from "./signer.js";

/**
 * Self-contained dry-run + local mock simulation demo showing the full MultiHopper
 * solana-agent-kit integration without requiring a live API key or mainnet SOL.
 */
async function main(): Promise<void> {
  const walletKp = Keypair.generate();
  const recipientKp = Keypair.generate();
  const ephemeralSigner = Keypair.generate();
  const blockhash = Keypair.generate().publicKey.toBase58();

  const buildV0 = (addEphemeral = false) => {
    const ix = SystemProgram.transfer({
      fromPubkey: walletKp.publicKey,
      toPubkey: recipientKp.publicKey,
      lamports: 1_000,
    });
    const msg = new TransactionMessage({
      payerKey: walletKp.publicKey,
      recentBlockhash: blockhash,
      instructions: [ix],
    }).compileToV0Message();
    const vtx = new VersionedTransaction(msg);
    if (addEphemeral) vtx.sign([ephemeralSigner]);
    return Buffer.from(vtx.serialize()).toString("base64");
  };

  const buildLegacy = () => {
    const tx = new Transaction({ feePayer: walletKp.publicKey, recentBlockhash: blockhash }).add(
      SystemProgram.transfer({
        fromPubkey: walletKp.publicKey,
        toPubkey: recipientKp.publicKey,
        lamports: 1_000,
      }),
    );
    return Buffer.from(tx.serialize({ requireAllSignatures: false })).toString("base64");
  };

  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {};
    res.setHeader("Content-Type", "application/json");
    if (req.url === "/api/v1/transfers/estimate") {
      res.end(JSON.stringify({ tier: "standard", percentFeeBps: 50, totalFlatFeeLamports: 42_000, usdEquivalent: 150.0 }));
      return;
    }
    if (req.url === "/api/v1/transfers" && req.method === "POST") {
      res.end(JSON.stringify({ transfer: { id: 101, status: "awaiting_preparation" } }));
      return;
    }
    if (req.url === "/api/v1/transfers/101/prepare") {
      res.end(
        JSON.stringify({
          transfer: { id: 101, status: "awaiting_signature" },
          preparedTxs: {
            keeperFundingTx: buildV0(false),
            routeInitTxs: [{ base64: buildV0(false) }],
            orchestratorInitTx: buildLegacy(),
            sessionInitTxs: [buildV0(false)],
            dispersionInitTxs: [],
            recentBlockhash: blockhash,
            lastValidBlockHeight: 289043200,
          },
        }),
      );
      return;
    }
    if (req.url === "/api/v1/transfers/101/confirm-broadcast") {
      const status = body.orchestratorInitSignature ? "processing" : "funding_confirmed";
      res.end(JSON.stringify({ transfer: { id: 101, status } }));
      return;
    }
    if (req.url === "/api/v1/transfers/101") {
      res.end(JSON.stringify({ transfer: { id: 101, status: "completed", hops: 3, completedHops: 3 } }));
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: { code: "NOT_FOUND", message: req.url } }));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;

  try {
    const client = new MultiHopperClient({
      apiKey: "mh_test_demo_simulation_key",
      network: "devnet",
      baseUrl: `http://127.0.0.1:${port}`,
    });
    const connection = new Connection("https://api.devnet.solana.com");
    const wallet = createKeypairWallet(walletKp);
    const router = new MultiHopperRouter(client, connection, wallet);

    const routePlan = planOptimalMultiHopRoute({
      inputToken: "BONK",
      outputToken: "mSOL",
      amountUsd: 3500,
      maxSlippageBps: 100,
    });

    const dry = await router.execute(
      {
        tokenMint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        amountRaw: "150000000",
        amountTokens: "150.0",
        tokenDecimals: 6,
        tokenSymbol: "USDC",
        sourceOwner: walletKp.publicKey.toBase58(),
        recipientWallet: recipientKp.publicKey.toBase58(),
        hops: 3,
        slippageBps: 50,
      },
      { dryRun: true, skipWalletBalanceCheck: true },
    );

    const sim = await router.execute(
      {
        tokenMint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        amountRaw: "150000000",
        amountTokens: "150.0",
        tokenDecimals: 6,
        tokenSymbol: "USDC",
        sourceOwner: walletKp.publicKey.toBase58(),
        recipientWallet: recipientKp.publicKey.toBase58(),
        hops: 3,
        slippageBps: 50,
      },
      {
        dryRun: false,
        skipWalletBalanceCheck: true,
        broadcastSignedBase64: async (_b64, stage) => `sim_sig_${stage}_${Date.now()}`,
      },
    );

    console.log(
      JSON.stringify(
        {
          pluginName: MultiHopperPlugin.name,
          registeredActions: MultiHopperPlugin.actions.map((a) => a.name),
          optimalRoutePlanSample: {
            pair: `${routePlan.inputToken.symbol}->${routePlan.outputToken.symbol}`,
            amountUsd: routePlan.amountUsd,
            directSlippageBps: routePlan.direct.effectiveSlippageBps,
            twoHopSlippageBps: routePlan.twoHop.effectiveSlippageBps,
            threeHopSplitSlippageBps: routePlan.threeHopSplit.effectiveSlippageBps,
            slippageSavedVsDirectBps: routePlan.slippageSavedVsDirectBps,
            usdSavedVsDirect: routePlan.usdSavedVsDirect,
            legs: routePlan.threeHopSplit.legs,
          },
          dryRunResult: dry,
          simulatedExecutionResult: sim,
        },
        null,
        2,
      ),
    );
  } finally {
    server.close();
  }
}

await main();
