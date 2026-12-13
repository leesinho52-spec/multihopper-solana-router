import crypto from "node:crypto";
import { DEFAULT_ENDPOINTS, assertNetworkAndApiKey } from "./guards.js";
import type {
  ConfirmBroadcastRequest,
  CreateTransferRequest,
  CustomHopStep,
  EstimateRequest,
  EstimateResponse,
  HopLibraryEntry,
  MultiHopperNetwork,
  PrepareTransferResponse,
  RouteTemplate,
  TransferRecord,
} from "./types.js";

export interface MultiHopperClientOptions {
  apiKey: string;
  network?: MultiHopperNetwork;
  allowMainnet?: boolean;
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  /** Per-attempt HTTP timeout in milliseconds (default 15_000) */
  timeoutMs?: number;
  /** Maximum retries on transient 429/502/503/504 or network timeouts (default 2) */
  maxRetries?: number;
  /** Base exponential backoff delay in milliseconds (default 50) */
  retryBaseDelayMs?: number;
}

const RETRYABLE_HTTP_STATUSES = new Set([429, 502, 503, 504]);

export class MultiHopperApiError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(`MultiHopper API error (${status} / ${code}): ${message}`);
    this.status = status;
    this.code = code;
  }
}

export class MultiHopperClient {
  public readonly network: MultiHopperNetwork;
  public readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly retryBaseDelayMs: number;

  constructor(options: MultiHopperClientOptions) {
    this.network = options.network ?? "devnet";
    const allowMainnet = options.allowMainnet ?? process.env.MULTIHOPPER_ALLOW_MAINNET === "true";
    assertNetworkAndApiKey(this.network, options.apiKey, allowMainnet);
    this.apiKey = options.apiKey.trim();
    this.baseUrl = (options.baseUrl ?? DEFAULT_ENDPOINTS[this.network]).replace(/\/+$/, "");
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.maxRetries = Math.max(0, options.maxRetries ?? 2);
    this.retryBaseDelayMs = Math.max(0, options.retryBaseDelayMs ?? 50);
  }

  private async request<T>(
    method: "GET" | "POST" | "DELETE",
    path: string,
    body?: unknown,
    idempotent = false,
  ): Promise<T> {
    const headers: Record<string, string> = {
      "x-api-key": this.apiKey,
      Accept: "application/json",
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    // Generate Idempotency-Key ONCE before retries so retry attempts never create duplicate transfers.
    if (idempotent) {
      headers["Idempotency-Key"] = crypto.randomUUID();
    }

    const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
    let lastError: unknown;

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
          method,
          headers,
          body: serializedBody,
          signal: controller.signal,
        });
        clearTimeout(timer);

        const text = await res.text();
        let parsed: Record<string, unknown> = {};
        if (text) {
          try {
            parsed = JSON.parse(text) as Record<string, unknown>;
          } catch {
            parsed = { raw: text };
          }
        }

        if (!res.ok) {
          const errObj = (parsed.error ?? {}) as { code?: string; message?: string };
          const apiErr = new MultiHopperApiError(
            res.status,
            errObj.code ?? `HTTP_${res.status}`,
            errObj.message ?? (typeof parsed.message === "string" ? parsed.message : res.statusText),
          );
          if (RETRYABLE_HTTP_STATUSES.has(res.status) && attempt < this.maxRetries) {
            lastError = apiErr;
            if (this.retryBaseDelayMs > 0) {
              await new Promise((r) => setTimeout(r, this.retryBaseDelayMs * 2 ** attempt));
            }
            continue;
          }
          throw apiErr;
        }

        return parsed as T;
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof MultiHopperApiError) {
          throw err;
        }
        const isAbort = err instanceof Error && err.name === "AbortError";
        const wrapped = isAbort
          ? new MultiHopperApiError(408, "REQUEST_TIMEOUT", `Request timed out after ${this.timeoutMs} ms (${method} ${path})`)
          : new MultiHopperApiError(0, "NETWORK_ERROR", err instanceof Error ? err.message : String(err));
        lastError = wrapped;
        if (attempt < this.maxRetries) {
          if (this.retryBaseDelayMs > 0) {
            await new Promise((r) => setTimeout(r, this.retryBaseDelayMs * 2 ** attempt));
          }
          continue;
        }
        throw wrapped;
      }
    }

    throw lastError instanceof Error ? lastError : new MultiHopperApiError(0, "NETWORK_ERROR", "Request failed");
  }

  estimateFees(payload: EstimateRequest): Promise<EstimateResponse> {
    return this.request<EstimateResponse>("POST", "/api/v1/transfers/estimate", payload);
  }

  createTransfer(payload: CreateTransferRequest): Promise<{ transfer: TransferRecord }> {
    return this.request<{ transfer: TransferRecord }>(
      "POST",
      "/api/v1/transfers",
      payload,
      true,
    );
  }

  prepareTransfer(transferId: string | number): Promise<PrepareTransferResponse> {
    return this.request<PrepareTransferResponse>(
      "POST",
      `/api/v1/transfers/${encodeURIComponent(String(transferId))}/prepare`,
      undefined,
      true,
    );
  }

  confirmBroadcast(
    transferId: string | number,
    payload: ConfirmBroadcastRequest,
  ): Promise<{ transfer: TransferRecord }> {
    return this.request<{ transfer: TransferRecord }>(
      "POST",
      `/api/v1/transfers/${encodeURIComponent(String(transferId))}/confirm-broadcast`,
      payload,
      true,
    );
  }

  getTransfer(transferId: string | number): Promise<{ transfer: TransferRecord }> {
    return this.request<{ transfer: TransferRecord }>(
      "GET",
      `/api/v1/transfers/${encodeURIComponent(String(transferId))}`,
    );
  }

  listTransfers(): Promise<{ transfers: TransferRecord[] }> {
    return this.request<{ transfers: TransferRecord[] }>("GET", "/api/v1/transfers");
  }

  getHopLibrary(): Promise<{ hops: HopLibraryEntry[] }> {
    return this.request<{ hops: HopLibraryEntry[] }>("GET", "/api/v1/hop-library");
  }

  listRouteTemplates(): Promise<{ templates: RouteTemplate[] }> {
    return this.request<{ templates: RouteTemplate[] }>("GET", "/api/v1/route-templates");
  }

  createRouteTemplate(name: string, hops: CustomHopStep[]): Promise<{ template: RouteTemplate }> {
    return this.request<{ template: RouteTemplate }>(
      "POST",
      "/api/v1/route-templates",
      { name, hops },
      true,
    );
  }

  getUsage(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>("GET", "/api/v1/usage");
  }
}
