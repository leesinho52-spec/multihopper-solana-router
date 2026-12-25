import {
  ComputeBudgetProgram,
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";
import {
  LAMPORTS_PER_SOL,
  SPL_TOKEN_ACCOUNT_BYTES,
  auditRentDrift,
  evaluateAgentMandate,
} from "./mandate_guard.mjs";

export const DEFAULT_DEVNET_RPC = "https://api.devnet.solana.com";

/**
 * Validates mandate inputs BEFORE constructing PublicKeys or touching RPC, then
 * compiles a real Solana v0 VersionedTransaction (ComputeBudget + SystemProgram)
 * and runs live Devnet RPC pre-flight queries without broadcasting.
 */
export async function runLiveDevnetPreflight(options = {}) {
  const rpcUrl = options.rpcUrl || process.env.SOLANA_DEVNET_RPC_URL || DEFAULT_DEVNET_RPC;
  const solPriceUsd = options.solPriceUsd ?? 58.82;
  const computeUnits = options.computeUnits ?? 200_000;
  const priorityFeeMicroLamports = options.priorityFeeMicroLamports ?? 100_000;
  const transferLamports = options.transferLamports ?? 10_000;
  const amountUsd = options.amountUsd ?? 500;
  const slippageBps = options.slippageBps ?? 52;
  const accountDataBytes = options.accountDataBytes ?? SPL_TOKEN_ACCOUNT_BYTES;

  const rawPayer = options.payer !== undefined ? options.payer : Keypair.generate().publicKey.toBase58();
  const rawRecipient = options.recipient !== undefined ? options.recipient : Keypair.generate().publicKey.toBase58();

  const mandateCheck = evaluateAgentMandate(
    {
      network: options.network || "devnet",
      payer: rawPayer,
      recipient: rawRecipient,
      transferLamports,
      amountUsd,
      slippageBps,
      computeUnits,
      priorityFeeMicroLamports,
      memo: options.memo || "",
    },
    options.policyOverrides || {},
  );

  if (!mandateCheck.passed) {
    return {
      status: "BLOCKED_PRE_RPC",
      broadcasted: false,
      rpcUrl,
      mandateCheck,
    };
  }

  const payerPubkey = new PublicKey(rawPayer);
  const recipientPubkey = new PublicKey(rawRecipient);

  const connection = new Connection(rpcUrl, "confirmed");
  const t0 = performance.now();

  const [version, slot, blockhashInfo, liveRentLamports] = await Promise.all([
    connection.getVersion(),
    connection.getSlot("confirmed"),
    connection.getLatestBlockhash("confirmed"),
    connection.getMinimumBalanceForRentExemption(accountDataBytes),
  ]);

  const instructions = [
    ComputeBudgetProgram.setComputeUnitLimit({ units: computeUnits }),
    ComputeBudgetProgram.setComputeUnitPrice({ microLamports: priorityFeeMicroLamports }),
    SystemProgram.transfer({
      fromPubkey: payerPubkey,
      toPubkey: recipientPubkey,
      lamports: transferLamports,
    }),
  ];

  const v0Message = new TransactionMessage({
    payerKey: payerPubkey,
    recentBlockhash: blockhashInfo.blockhash,
    instructions,
  }).compileToV0Message();

  const versionedTx = new VersionedTransaction(v0Message);
  const serializedBytes = versionedTx.serialize().length;

  const feeResponse = await connection.getFeeForMessage(v0Message, "confirmed");
  const elapsedMs = Math.round(performance.now() - t0);

  const feeLamports = feeResponse?.value ?? null;
  if (typeof feeLamports !== "number" || feeLamports <= 0) {
    throw new Error(`RPC getFeeForMessage returned invalid fee: ${JSON.stringify(feeResponse)}`);
  }

  const expectedPriorityFeeLamports = Math.ceil((computeUnits * priorityFeeMicroLamports) / 1_000_000);
  const baseSignatureFeeLamports = Math.max(0, feeLamports - expectedPriorityFeeLamports);
  const feeSol = Number((feeLamports / LAMPORTS_PER_SOL).toFixed(9));
  const feeUsd = Number((feeSol * solPriceUsd).toFixed(6));

  const rentAudit = auditRentDrift(liveRentLamports, accountDataBytes, solPriceUsd);

  return {
    status: "PREFLIGHT_VERIFIED",
    broadcasted: false,
    checkedAtUtc: new Date().toISOString(),
    rpcUrl,
    rpcRoundTripMs: elapsedMs,
    runtime: {
      solanaCore: version["solana-core"],
      featureSet: version["feature-set"] ?? null,
      slot,
      lastValidBlockHeight: blockhashInfo.lastValidBlockHeight,
      blockhashPrefix: `${blockhashInfo.blockhash.slice(0, 12)}...`,
      blockhashFull: blockhashInfo.blockhash,
    },
    versionedV0Tx: {
      version: v0Message.version,
      instructionCount: instructions.length,
      serializedBytes,
      computeUnits,
      priorityFeeMicroLamports,
      payer: payerPubkey.toBase58(),
      recipient: recipientPubkey.toBase58(),
    },
    liveFeeTelemetry: {
      totalFeeLamports: feeLamports,
      baseSignatureFeeLamports,
      priorityFeeLamports: expectedPriorityFeeLamports,
      feeSol,
      feeUsd,
      solPriceUsd,
    },
    rentAudit,
    mandateCheck,
  };
}
