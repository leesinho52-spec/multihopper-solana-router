export interface AgentMandatePolicy {
  network: "devnet" | "mainnet" | "testnet";
  allowMainnet: boolean;
  maxAmountUsd: number;
  maxSlippageBps: number;
  maxPriorityFeeMicroLamports: number;
  maxComputeUnits: number;
  maxBlockhashAgeSlots: number;
  forbidCircularSelfTransfer: boolean;
  allowOverrideFromPromptText: boolean;
}

export interface MandateViolation {
  code: string;
  message: string;
}

export interface MandateEvaluationResult {
  decision: "PASS" | "BLOCK";
  passed: boolean;
  violationCount: number;
  violations: MandateViolation[];
  policy: AgentMandatePolicy;
}

export interface RentDriftAudit {
  dataBytes: number;
  liveRentLamports: number;
  legacyBaselineLamports: number;
  deltaLamports: number;
  driftPct: number;
  overquoteMultiple: number;
  liveRentSol: number;
  legacyRentSol: number;
  liveRentUsd: number;
  legacyRentUsd: number;
  solPriceUsd: number;
  status: "RENT_DRIFT_DETECTED" | "ALIGNED";
}

export interface SolGuardAction {
  name: string;
  similes: string[];
  description: string;
  examples: unknown[];
  schema: unknown;
  handler: (agent: Record<string, unknown>, rawInput: Record<string, unknown>) => Promise<Record<string, unknown>>;
}

export declare const DEFAULT_DEVNET_RPC: string;
export declare const LEGACY_SPL_ACCOUNT_RENT_LAMPORTS: number;
export declare const SPL_TOKEN_ACCOUNT_BYTES: number;
export declare const LAMPORTS_PER_SOL: number;
export declare const DEFAULT_AGENT_MANDATE: Readonly<AgentMandatePolicy>;
export declare function assertValidSolanaKey(value: string, fieldName: string): unknown;
export declare function auditRentDrift(liveRentLamports: number, dataBytes?: number, solPriceUsd?: number): RentDriftAudit;
export declare function evaluateAgentMandate(request: Record<string, unknown>, policyOverrides?: Partial<AgentMandatePolicy>): MandateEvaluationResult;
export declare function runLiveDevnetPreflight(options?: Record<string, unknown>): Promise<Record<string, unknown>>;
export declare const solguardDevnetPreflightAction: SolGuardAction;
export declare const solguardValidateMandateAction: SolGuardAction;
export declare const solguardAuditRentDriftAction: SolGuardAction;
export declare const solguardCompareRouteSafetyAction: SolGuardAction;
export declare const solguardVerifyX402PaymentAction: SolGuardAction;
export declare const solguardProbeX402EndpointAction: SolGuardAction;
export declare const solguardVerifyX402SplitOrStreamAction: SolGuardAction;
export declare const solguardVerifyX402ClearanceAction: SolGuardAction;
export declare const SOLANA_MAX_WIRE_BYTES: number;
export declare const DEFAULT_CLEARANCE_POLICY: Readonly<Record<string, unknown>>;
export declare class InMemoryTermsPinStore {
  getPin(requestBinding: string): Record<string, unknown> | null;
  pinTerms(requestBinding: string, terms: Record<string, unknown>): Record<string, unknown> | null;
  touchClearance(requestBinding: string): Record<string, unknown> | null;
}
export declare function inspectSolanaWireSignatures(
  wireTxBase64: string,
  options?: { requireNonZeroSignatures?: boolean; maxAllowedSignatures?: number },
): Record<string, unknown>;
export declare function verifyX402Clearance(
  input: string | Record<string, unknown>,
  policyOverrides?: Record<string, unknown>,
  runtimeContext?: Record<string, unknown>,
): Record<string, unknown>;
export declare function verifyClearanceReceiptHash(receipt: Record<string, unknown>): {
  valid: boolean;
  expectedHash: string | null;
  actualHash: string | null;
};
export declare function createSpendClearanceOracleHandler(
  config?: Record<string, unknown>,
): (req: unknown, res: unknown) => Promise<void>;
export declare const DEFAULT_SPLIT_STREAM_POLICY: Readonly<Record<string, unknown>>;
export declare class InMemoryStreamBudgetStore {
  getState(streamId: string): Record<string, unknown> | null;
  recordChunk(streamId: string, entry: { chunkIndex: number; amountUsd: number; expiresAtEpochSec?: number | null }): Record<string, unknown>;
}
export declare function verifyX402SplitPayouts(
  input: Record<string, unknown>,
  policyOverrides?: Record<string, unknown>,
  runtimeContext?: Record<string, unknown>,
): Record<string, unknown>;
export declare function verifyX402MeteredStream(
  input: Record<string, unknown>,
  policyOverrides?: Record<string, unknown>,
  runtimeContext?: Record<string, unknown>,
): Record<string, unknown>;
export declare function verifyX402SplitStreamReceiptHash(receipt: Record<string, unknown>): {
  valid: boolean;
  expectedHash: string | null;
  actualHash: string | null;
};
export declare class InMemoryReplayStore {
  constructor(ttlMs?: number);
  hasSettled(key: string, nowMs?: number): boolean;
  markSettled(key: string, nowMs?: number): void;
  size(nowMs?: number): number;
}
export declare function sanitizeX402HeaderValue(rawValue: unknown, headerName?: string): {
  ok: boolean;
  value?: string;
  code?: string;
  error?: string;
};
export declare function buildX402ChallengeEnvelope(options: Record<string, unknown>): Record<string, unknown>;
export declare function createX402HttpMiddleware(
  config: Record<string, unknown>,
  handler: (req: unknown, ctx: Record<string, unknown>) => Promise<unknown> | unknown,
): (req: unknown, res: unknown) => Promise<void>;
export declare function probeX402HttpEndpoint(url: string, options?: Record<string, unknown>): Promise<Record<string, unknown>>;
export declare function verifyX402PaymentIntent(
  input: string | Record<string, unknown>,
  policyOverrides?: Record<string, unknown>,
  runtimeContext?: Record<string, unknown>,
): Record<string, unknown>;
export declare function verifyX402ReceiptHash(receipt: Record<string, unknown>): {
  valid: boolean;
  expectedHash: string | null;
  actualHash: string | null;
};
export declare function parseX402PaymentRequired(input: unknown): {
  ok: boolean;
  requirement?: Record<string, unknown>;
  x402Version?: number;
  error?: string;
};
export declare function auditSvmRoleSeparation(input?: Record<string, unknown>, policyOverrides?: Record<string, unknown>): Record<string, unknown>;
export declare function normalizeAndAuditPaidRouteScope(input?: Record<string, unknown>): Record<string, unknown>;
export declare function scanPaySemSourceDefects(sourceCode: string): Record<string, unknown>;
export declare function auditPostQuantumWireReadiness(input?: Record<string, unknown>): Record<string, unknown>;
export declare function runFullRoleAndPqAudit(input?: Record<string, unknown>, policyOverrides?: Record<string, unknown>): Record<string, unknown>;
export declare const SolGuardPlugin: {
  name: string;
  methods: Record<string, (agent: Record<string, unknown>, input: Record<string, unknown>) => Promise<Record<string, unknown>>>;
  actions: SolGuardAction[];
  initialize: () => void;
};
export declare function createSolGuardMcpServer(agentContext?: Record<string, unknown>): unknown;
export declare function startSolGuardMcpServer(agentContext?: Record<string, unknown>): Promise<unknown>;
