import {
  Connection,
  Keypair,
  PublicKey,
  Transaction,
  VersionedTransaction,
  type SendOptions,
} from "@solana/web3.js";
import { MultiHopperClient } from "./client.js";
import {
  assertFreshQuote,
  buildDefaultGuardPolicy,
  computeTrmAndSolBudget,
  validateTransferPolicy,
} from "./guards.js";
import type {
  ConfirmBroadcastRequest,
  CreateTransferRequest,
  GuardPolicy,
  PreparedTxs,
  SolanaWalletLike,
  TransferRecord,
  TrmBudgetBreakdown,
} from "./types.js";

export interface RouteExecutionOptions {
  dryRun?: boolean;
  policy?: Partial<GuardPolicy>;
  estimatedDurationHours?: number;
  pollIntervalMs?: number;
  maxPollAttempts?: number;
  skipWalletBalanceCheck?: boolean;
  /** Optional current Solana block height to reject expired prepared blockhashes before signing */
  currentBlockHeight?: number;
  /** Optional custom broadcaster for simulation / unit tests without live RPC */
  broadcastSignedBase64?: (signedBase64: string, stage: string) => Promise<string>;
}

const TERMINAL_TRANSFER_STATUSES = new Set(["completed", "failed", "refunded", "rescued"]);

export interface RouteExecutionResult {
  dryRun: boolean;
  transferId?: string | number;
  status: string;
  estimate: {
    tier: string;
    percentFeeBps: number;
    totalFlatFeeLamports: number;
    usdEquivalent: number;
  };
  trmBudget: TrmBudgetBreakdown;
  keeperFundingSignature?: string;
  routeInitSignatures: string[];
  orchestratorInitSignature?: string;
  sessionInitSignatures: string[];
  dispersionInitSignatures: string[];
  auditLog: string[];
}

export function createKeypairWallet(keypair: Keypair): SolanaWalletLike {
  return {
    publicKey: keypair.publicKey,
    async signTransaction<T extends Transaction | VersionedTransaction>(tx: T): Promise<T> {
      if (tx instanceof VersionedTransaction) {
        // Preserve any server ephemeral partial signatures already attached to the message
        tx.sign([keypair]);
      } else {
        tx.partialSign(keypair);
      }
      return tx;
    },
  };
}

export async function signPreparedBase64Tx(
  base64Tx: string,
  wallet: SolanaWalletLike,
  kind: "versioned" | "legacy",
): Promise<{ signedBase64: string; rawBytes: Uint8Array }> {
  const bytes = Buffer.from(base64Tx, "base64");
  if (kind === "versioned") {
    const vtx = VersionedTransaction.deserialize(bytes);
    const signed = await wallet.signTransaction(vtx);
    const raw = signed.serialize();
    return { signedBase64: Buffer.from(raw).toString("base64"), rawBytes: raw };
  }
  const legacy = Transaction.from(bytes);
  const signed = await wallet.signTransaction(legacy);
  const raw = signed.serialize({ requireAllSignatures: false });
  return { signedBase64: Buffer.from(raw).toString("base64"), rawBytes: raw };
}

function unwrapRouteTx(entry: string | { base64: string }): string {
  return typeof entry === "string" ? entry : entry.base64;
}

export class MultiHopperRouter {
  private readonly client: MultiHopperClient;
  private readonly connection: Connection;
  private readonly wallet: SolanaWalletLike;

  constructor(client: MultiHopperClient, connection: Connection, wallet: SolanaWalletLike) {
    this.client = client;
    this.connection = connection;
    this.wallet = wallet;
  }

  private async broadcastTx(
    base64Tx: string,
    kind: "versioned" | "legacy",
    stage: string,
    customBroadcaster?: (signedBase64: string, stage: string) => Promise<string>,
  ): Promise<string> {
    const { signedBase64, rawBytes } = await signPreparedBase64Tx(base64Tx, this.wallet, kind);
    if (customBroadcaster) {
      return customBroadcaster(signedBase64, stage);
    }
    const opts: SendOptions = { skipPreflight: false, preflightCommitment: "confirmed" };
    return this.connection.sendRawTransaction(rawBytes, opts);
  }

  async execute(
    req: CreateTransferRequest,
    options: RouteExecutionOptions = {},
  ): Promise<RouteExecutionResult> {
    const dryRun = options.dryRun ?? true;
    const policy = buildDefaultGuardPolicy(this.client.network, options.policy);
    const auditLog: string[] = [];

    // 1. Validate request shape, destination shares, hops (1..64), and slippage ceiling
    validateTransferPolicy(req, policy);
    const hopCount = req.route ? req.route.length : (req.hops ?? 3);
    const destinationCount = req.destinations ? req.destinations.length : 1;
    auditLog.push(
      `[guard] validated policy: network=${policy.network} hops=${hopCount} destinations=${destinationCount} maxSlippageBps=${policy.maxSlippageBps}`,
    );

    // 2. Estimate on-chain fees + enforce quote freshness + compute TRM screening SOL requirement
    const estimate = await this.client.estimateFees({
      tokenMint: req.tokenMint,
      amountRaw: req.amountRaw,
      tokenDecimals: req.tokenDecimals,
      hops: hopCount,
    });
    assertFreshQuote(estimate, policy);
    const trmBudget = computeTrmAndSolBudget({
      estimate,
      hops: hopCount,
      destinationCount,
      estimatedDurationHours: options.estimatedDurationHours,
      policy,
    });
    auditLog.push(
      `[estimate] tier=${estimate.tier} feeBps=${estimate.percentFeeBps} usd=$${estimate.usdEquivalent} trmWallets=${trmBudget.screenedWallets} totalSol=${trmBudget.totalSolRequired}`,
    );

    // 3. Verify SOL balance covers flat fee + TRM screening fee (unless explicitly skipped in unit mocks)
    if (!options.skipWalletBalanceCheck) {
      const ownerPubkey = new PublicKey(this.wallet.publicKey.toBase58());
      const lamports = await this.connection.getBalance(ownerPubkey);
      if (lamports < trmBudget.totalSolLamportsRequired) {
        throw new Error(
          `Insufficient SOL for MultiHopper flat fee + TRM screening: wallet holds ${lamports} lamports, needs ${trmBudget.totalSolLamportsRequired} lamports (${trmBudget.totalSolRequired} SOL).`,
        );
      }
      auditLog.push(`[balance] wallet SOL balance=${lamports} >= required=${trmBudget.totalSolLamportsRequired}`);
    }

    if (dryRun) {
      auditLog.push("[dry-run] stopped before POST /transfers and transaction signing.");
      return {
        dryRun: true,
        status: "dry_run_passed",
        estimate,
        trmBudget,
        routeInitSignatures: [],
        sessionInitSignatures: [],
        dispersionInitSignatures: [],
        auditLog,
      };
    }

    // 4. Create transfer & prepare transaction bundles
    const created = await this.client.createTransfer(req);
    const transferId = created.transfer.id;
    auditLog.push(`[create] transferId=${transferId} status=${created.transfer.status}`);

    const prepared = await this.client.prepareTransfer(transferId);
    const txs: PreparedTxs = prepared.preparedTxs;
    if (
      options.currentBlockHeight !== undefined &&
      txs.lastValidBlockHeight > 0 &&
      options.currentBlockHeight > txs.lastValidBlockHeight
    ) {
      throw new Error(
        `Prepared transaction blockhash expired: currentBlockHeight ${options.currentBlockHeight} > lastValidBlockHeight ${txs.lastValidBlockHeight}.`,
      );
    }
    const hasAnyPreparedTx =
      txs.keeperFundingTx !== null ||
      txs.routeInitTxs.length > 0 ||
      txs.orchestratorInitTx !== null ||
      txs.sessionInitTxs.length > 0 ||
      (txs.dispersionInitTxs?.length ?? 0) > 0;
    if (!hasAnyPreparedTx) {
      throw new Error(`Prepared transfer ${transferId} returned an empty transaction bundle.`);
    }
    auditLog.push(`[prepare] blockhash=${txs.recentBlockhash} lastValid=${txs.lastValidBlockHeight}`);

    // 5. Phase 1: Broadcast keeperFundingTx FIRST and confirm immediately (skip if null on resume)
    let keeperFundingSignature: string | undefined;
    if (txs.keeperFundingTx !== null) {
      keeperFundingSignature = await this.broadcastTx(
        txs.keeperFundingTx,
        "versioned",
        "keeperFundingTx",
        options.broadcastSignedBase64,
      );
      await this.client.confirmBroadcast(transferId, {
        keeperFundingSignature,
        routeInitSignatures: [],
      });
      auditLog.push(`[phase-1] keeperFundingTx confirmed=${keeperFundingSignature}`);
    } else {
      auditLog.push("[phase-1] keeperFundingTx already null (resumed route)");
    }

    // 6. Phase 2: routeInitTxs -> orchestratorInitTx -> sessionInitTxs -> dispersionInitTxs
    const routeInitSignatures: string[] = [];
    for (const [idx, entry] of txs.routeInitTxs.entries()) {
      const sig = await this.broadcastTx(
        unwrapRouteTx(entry),
        "versioned",
        `routeInitTxs[${idx}]`,
        options.broadcastSignedBase64,
      );
      routeInitSignatures.push(sig);
    }

    let orchestratorInitSignature: string | undefined;
    if (txs.orchestratorInitTx !== null) {
      orchestratorInitSignature = await this.broadcastTx(
        txs.orchestratorInitTx,
        "legacy",
        "orchestratorInitTx",
        options.broadcastSignedBase64,
      );
    }

    const sessionInitSignatures: string[] = [];
    for (const [idx, raw] of txs.sessionInitTxs.entries()) {
      const sig = await this.broadcastTx(
        raw,
        "versioned",
        `sessionInitTxs[${idx}]`,
        options.broadcastSignedBase64,
      );
      sessionInitSignatures.push(sig);
    }

    const dispersionInitSignatures: string[] = [];
    for (const [idx, raw] of (txs.dispersionInitTxs ?? []).entries()) {
      const sig = await this.broadcastTx(
        raw,
        "versioned",
        `dispersionInitTxs[${idx}]`,
        options.broadcastSignedBase64,
      );
      dispersionInitSignatures.push(sig);
    }

    const finalPayload: ConfirmBroadcastRequest = {
      routeInitSignatures,
      ...(keeperFundingSignature ? { keeperFundingSignature } : {}),
      ...(orchestratorInitSignature ? { orchestratorInitSignature } : {}),
      ...(sessionInitSignatures.length > 0 ? { sessionInitSignatures } : {}),
      ...(dispersionInitSignatures.length > 0 ? { dispersionInitSignatures } : {}),
    };
    const confirmed = await this.client.confirmBroadcast(transferId, finalPayload);
    auditLog.push(`[phase-2] confirm-broadcast status=${confirmed.transfer.status}`);

    // 7. Bounded status polling
    const maxPolls = options.maxPollAttempts ?? 1;
    const pollDelay = options.pollIntervalMs ?? 50;
    let latest: TransferRecord = confirmed.transfer;
    for (let attempt = 0; attempt < maxPolls; attempt++) {
      if (TERMINAL_TRANSFER_STATUSES.has(latest.status)) break;
      const polled = await this.client.getTransfer(transferId);
      latest = polled.transfer;
      if (attempt + 1 < maxPolls && !TERMINAL_TRANSFER_STATUSES.has(latest.status)) {
        await new Promise((r) => setTimeout(r, pollDelay));
      }
    }
    auditLog.push(`[status] final=${latest.status}`);

    return {
      dryRun: false,
      transferId,
      status: latest.status,
      estimate,
      trmBudget,
      keeperFundingSignature,
      routeInitSignatures,
      orchestratorInitSignature,
      sessionInitSignatures,
      dispersionInitSignatures,
      auditLog,
    };
  }
}
