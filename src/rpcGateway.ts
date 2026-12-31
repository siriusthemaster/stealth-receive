/**
 * Hardened JSON-RPC gateway with primary node, fast-evict for stalled/429 endpoints,
 * hedged racing fallback, and strict chainId validation (modeled on z0r0z/tacit 6cc793b, a68eb85).
 *
 * Failover rules (z0r0z/tacit 6cc793b):
 *  - A custom user RPC, when given, always leads while it is up. Public RPCs stand behind it and
 *    take turns from one request to the next, so fallback load is spread instead of always landing
 *    on the same public node.
 *  - A node that has not answered after the stall threshold (hedgeDelayMs) is raced by the NEXT
 *    candidate only; candidates join one at a time, and the first trusted answer wins.
 *  - Busy / rate-limited nodes rest for restMs; nodes out of quota (exhausted) rest longer
 *    (spentRestMs); wrong-chain nodes rest for wrongChainRestMs and are never retried while resting.
 *  - A node that cannot serve a request itself (method not supported, internal error, block or state
 *    it does not hold) is passed over for that request but not rested. A revert, or any other error
 *    about the call, is the chain's answer: it is thrown at once and no other node is asked.
 *  - A node that was still silent when a later node answered rests briefly (slowRestMs).
 *  - Answers are trusted only after the endpoint's chainId matched and the answer is consistent
 *    with the chain: block quantities are canonical hex, a block returned for a numbered request
 *    carries that number, and a head that is more than maxHeadLag blocks behind the highest head
 *    this gateway has already seen is rejected as stale. "safe" and "finalized" blocks trail the
 *    head by design, so the lag rule covers only eth_blockNumber and the "latest" block.
 *  - A block at least REORG_DEPTH below that head must keep the hash first seen for it. Blocks
 *    nearer the tip may change hash in an ordinary reorg.
 */
import type { Eip1193Request } from "./verifiedread.js";

export class ChainIdMismatchError extends Error {
  constructor(
    public readonly endpoint: string,
    public readonly expectedChainId: bigint,
    public readonly actualChainId: bigint,
  ) {
    super(
      `RPC endpoint ${endpoint} returned chainId ${actualChainId.toString()} (expected ${expectedChainId.toString()})`,
    );
    this.name = "ChainIdMismatchError";
  }
}

export class BlockConsistencyError extends Error {
  constructor(
    public readonly endpoint: string,
    public readonly method: string,
    message: string,
  ) {
    super(`RPC endpoint ${endpoint} returned an inconsistent ${method} answer: ${message}`);
    this.name = "BlockConsistencyError";
  }
}

export class RpcGatewayError extends Error {
  constructor(
    public readonly method: string,
    public readonly attempts: ReadonlyArray<{ endpoint: string; error: string }>,
  ) {
    const summary = attempts.map((a) => `${a.endpoint}: ${a.error}`).join("; ");
    super(`RPC gateway failed for ${method} across ${attempts.length} endpoint(s): ${summary}`);
    this.name = "RpcGatewayError";
  }
}

class JsonRpcExecutionError extends Error {
  constructor(
    public readonly code: number,
    message: string,
    public readonly data?: unknown,
  ) {
    super(message);
    this.name = "JsonRpcExecutionError";
  }
}

/** The node could not serve this request, which says nothing about the call: ask the next node. */
class NodeSideRpcError extends Error {
  constructor(code: number, message: string) {
    super(`RPC ${code}: ${message}`);
    this.name = "NodeSideRpcError";
  }
}

export type RpcGatewayOptions = {
  /** Ordered RPC URLs: index 0 is the primary node; subsequent entries are fallbacks. Optional when customRpc or publicEndpoints is given. */
  endpoints?: readonly string[];
  /** Custom user RPC. Leads whenever it is up; public RPCs rotate behind it. */
  customRpc?: string;
  /** Public RPC URLs placed behind the custom RPC (or behind endpoints). They take turns across requests. */
  publicEndpoints?: readonly string[];
  /** Strict expected chainId; any endpoint reporting a different chainId is rejected and evicted. */
  expectedChainId: number | bigint;
  /** Per-node timeout for standard (non-log) calls in ms. Default 2500. */
  quickTimeoutMs?: number;
  /** Per-node timeout for eth_getLogs in ms. Default 8000. */
  logTimeoutMs?: number;
  /** Overall budget for standard calls across nodes in ms. Default 4000. */
  budgetMs?: number;
  /** Delay before racing fallback endpoints while primary is still pending, ms. Default 350. */
  hedgeDelayMs?: number;
  /** Eviction rest period for stalled/429/5xx endpoints in ms. Default 30_000. */
  restMs?: number;
  /** Eviction quarantine period for wrong-chainId endpoints in ms. Default 300_000. */
  wrongChainRestMs?: number;
  /** Rest period for nodes that are out of quota / exhausted in ms. Default 300_000. */
  spentRestMs?: number;
  /** Rest period for a node that was still silent when a later node answered, in ms. Default 10_000. */
  slowRestMs?: number;
  /** How far behind the highest head already seen a head answer may be before it is rejected as stale. Default 64 blocks. */
  maxHeadLag?: number;
  /** Optional custom fetch implementation (useful for tests). */
  fetchImpl?: typeof fetch;
  /** Optional clock for deterministic testing. */
  now?: () => number;
};

const QUOTA_OR_RATE_LIMIT_RE =
  /usage limit|rate.?limit|too many requests|quota|current plan|limit exceeded|cu exceeded/i;
const EXHAUSTED_RE = /usage limit|quota|current plan|units per (hour|day|month)|daily limit|monthly limit|no longer available|payment required/i;
const BUSY_RE = /rate.?limit|too many requests|unavailable|over capacity|compute units|server busy|try again later/i;

const QUANTITY_RE = /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/u;
const HASH_RE = /^0x[0-9a-fA-F]{64}$/u;
/** Blocks this far below the highest head seen are treated as settled: their hash must not change. */
const REORG_DEPTH = 64n;

function parseQuantity(raw: unknown): bigint | null {
  if (typeof raw !== "string" || !QUANTITY_RE.test(raw)) return null;
  return BigInt(raw);
}

function dedupe(urls: readonly string[]): string[] {
  const out: string[] = [];
  for (const u of urls) if (typeof u === "string" && u.length > 0 && !out.includes(u)) out.push(u);
  return out;
}

function isExecutionRevert(code: number | undefined, message: string): boolean {
  return code === 3 || /revert/i.test(message);
}

/** Method not found, resource not found, resource unavailable, method not supported (JSON-RPC 2.0, EIP-1474). */
const NODE_SIDE_CODES = new Set([-32601, -32001, -32002, -32004]);
/** A block or state this node does not hold: it is behind the head, or pruned. Usually sent as -32000. */
const MISSING_DATA_RE =
  /header not found|unknown block|block not found|missing trie node|state .*(?:not |un)available|pruned/i;

function isNodeSideError(code: number, message: string, data: unknown): boolean {
  if (isExecutionRevert(code, message)) return false;
  // Some nodes wrap a revert in -32603 and leave only the revert data to tell it apart.
  if (code === -32603) return !(typeof data === "string" && /^0x[0-9a-f]{8,}$/i.test(data));
  return NODE_SIDE_CODES.has(code) || MISSING_DATA_RE.test(message);
}

function isQuotaOrRateLimitRpcError(code: number | undefined, message: string): boolean {
  if (isExecutionRevert(code, message)) return false;
  return code === -32005 || code === 429 || QUOTA_OR_RATE_LIMIT_RE.test(message);
}

function isEvictableHttpStatus(status: number): boolean {
  return status === 401 || status === 403 || status === 429 || status >= 500;
}

function parseChainId(raw: unknown, endpoint: string): bigint {
  if (typeof raw === "number" && Number.isInteger(raw) && raw >= 0) return BigInt(raw);
  if (typeof raw === "bigint" && raw >= 0n) return raw;
  if (typeof raw === "string" && /^0x[0-9a-fA-F]+$/u.test(raw)) return BigInt(raw);
  throw new Error(`Invalid eth_chainId response from ${endpoint}: ${String(raw)}`);
}

function abortAfter(ms: number, parent?: AbortSignal): { signal: AbortSignal; cleanup: () => void } {
  const ctrl = new AbortController();
  const onParentAbort = () => ctrl.abort(parent?.reason);
  if (parent) {
    if (parent.aborted) {
      ctrl.abort(parent.reason);
      return { signal: ctrl.signal, cleanup: () => undefined };
    }
    parent.addEventListener("abort", onParentAbort, { once: true });
  }
  const timer = setTimeout(() => ctrl.abort(new Error(`RPC timeout after ${ms}ms`)), Math.max(1, ms));
  return {
    signal: ctrl.signal,
    cleanup: () => {
      clearTimeout(timer);
      parent?.removeEventListener("abort", onParentAbort);
    },
  };
}

export class RpcGateway {
  readonly endpoints: readonly string[];
  readonly expectedChainId: bigint;
  private readonly quickTimeoutMs: number;
  private readonly logTimeoutMs: number;
  private readonly budgetMs: number;
  private readonly hedgeDelayMs: number;
  private readonly restMs: number;
  private readonly wrongChainRestMs: number;
  private readonly spentRestMs: number;
  private readonly slowRestMs: number;
  private readonly maxHeadLag: bigint;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;

  /** Endpoints that lead (custom RPC first, then any explicit endpoints). */
  private readonly leadEndpoints: readonly string[];
  /** Public endpoints that rotate behind the leaders. */
  private readonly rotatingEndpoints: readonly string[];
  private turn = 0;
  private bestHead: bigint | null = null;
  private readonly blockHashes = new Map<string, string>();

  private readonly resting = new Map<string, number>();
  private readonly verifiedChain = new Set<string>();
  private readonly wrongChain = new Map<string, ChainIdMismatchError>();
  private nextId = 1;

  constructor(opts: RpcGatewayOptions) {
    const explicit = [...(opts.endpoints ?? [])];
    const custom = opts.customRpc ? [opts.customRpc] : [];
    const lead = dedupe([...custom, ...explicit]);
    const pub = dedupe(opts.publicEndpoints ?? []).filter((u) => !lead.includes(u));
    if (lead.length + pub.length === 0) {
      throw new Error("RpcGateway requires at least one endpoint");
    }
    if (custom.length > 0 || pub.length > 0) {
      this.leadEndpoints = lead;
      this.rotatingEndpoints = pub.length > 0 ? pub : [];
    } else {
      // Legacy form: endpoints[0] leads, the remaining endpoints rotate behind it.
      this.leadEndpoints = explicit.slice(0, 1);
      this.rotatingEndpoints = explicit.slice(1);
    }
    this.endpoints = [...this.leadEndpoints, ...this.rotatingEndpoints];
    this.expectedChainId = BigInt(opts.expectedChainId);
    this.quickTimeoutMs = opts.quickTimeoutMs ?? 2500;
    this.logTimeoutMs = opts.logTimeoutMs ?? 8000;
    this.budgetMs = opts.budgetMs ?? 4000;
    this.hedgeDelayMs = opts.hedgeDelayMs ?? 350;
    this.restMs = opts.restMs ?? 30_000;
    this.wrongChainRestMs = opts.wrongChainRestMs ?? 300_000;
    this.spentRestMs = opts.spentRestMs ?? 300_000;
    this.slowRestMs = opts.slowRestMs ?? 10_000;
    this.maxHeadLag = BigInt(opts.maxHeadLag ?? 64);
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.now = opts.now ?? Date.now;
  }

  evictedEndpoints(): Map<string, number> {
    const t = this.now();
    const out = new Map<string, number>();
    for (const [u, until] of this.resting) {
      if (until > t) out.set(u, until);
    }
    return out;
  }

  private isResting(url: string): boolean {
    const until = this.resting.get(url);
    if (until === undefined) return false;
    if (until <= this.now()) {
      this.resting.delete(url);
      this.wrongChain.delete(url);
      this.verifiedChain.delete(url);
      return false;
    }
    return true;
  }

  /** Ask order for this request: leaders that are up, public nodes from the current turn, then resting nodes. */
  private orderForRequest(): string[] {
    const leadersUp = this.leadEndpoints.filter((u) => !this.isResting(u));
    const pubUp = this.rotatingEndpoints.filter((u) => !this.isResting(u));
    const k = pubUp.length > 0 ? this.turn++ % pubUp.length : 0;
    const rotated = [...pubUp.slice(k), ...pubUp.slice(0, k)];
    const first = [...leadersUp, ...rotated];
    const rest = this.endpoints.filter((u) => !first.includes(u) && !(this.isResting(u) && this.wrongChain.has(u)));
    return first.length > 0 ? [...first, ...rest] : [...this.endpoints.filter((u) => !this.wrongChain.has(u) || !this.isResting(u))];
  }

  private evict(url: string, durationMs: number, method: string, mismatch?: ChainIdMismatchError): void {
    if (method === "eth_getLogs" && !mismatch) return;
    // Never shorten a longer rest (for example an exhausted node's spentRestMs) already recorded.
    this.resting.set(url, Math.max(this.resting.get(url) ?? 0, this.now() + durationMs));
    this.verifiedChain.delete(url);
    if (mismatch) this.wrongChain.set(url, mismatch);
  }

  private async rawRpc(url: string, method: string, params: unknown[], timeoutMs: number, parentSignal?: AbortSignal): Promise<unknown> {
    const { signal, cleanup } = abortAfter(timeoutMs, parentSignal);
    try {
      const res = await this.fetchImpl(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: this.nextId++, method, params }),
        signal,
      });
      if (!res.ok) {
        if (res.status === 402) this.evict(url, this.spentRestMs, method);
        else if (isEvictableHttpStatus(res.status)) this.evict(url, this.restMs, method);
        throw new Error(`HTTP ${res.status}`);
      }
      const body = (await res.json()) as {
        result?: unknown;
        error?: { code?: number; message?: string; data?: unknown };
      };
      if (body.error) {
        const code = body.error.code ?? -32000;
        const msg = body.error.message ?? "RPC error";
        if (isExecutionRevert(code, msg)) {
          throw new JsonRpcExecutionError(code, msg, body.error.data);
        }
        if (isQuotaOrRateLimitRpcError(code, msg)) {
          const exhausted = EXHAUSTED_RE.test(msg) && !BUSY_RE.test(msg);
          this.evict(url, exhausted ? this.spentRestMs : this.restMs, method);
          throw new Error(`RPC ${code}: ${msg}`);
        }
        if (!isExecutionRevert(code, msg) && (EXHAUSTED_RE.test(msg) || BUSY_RE.test(msg))) {
          this.evict(url, EXHAUSTED_RE.test(msg) && !BUSY_RE.test(msg) ? this.spentRestMs : this.restMs, method);
          throw new Error(`RPC ${code}: ${msg}`);
        }
        if (isNodeSideError(code, msg, body.error.data)) throw new NodeSideRpcError(code, msg);
        if (method !== "eth_getLogs") {
          throw new JsonRpcExecutionError(code, msg, body.error.data);
        }
        throw new Error(`RPC ${code}: ${msg}`);
      }
      if (!("result" in body)) {
        this.evict(url, this.restMs, method);
        throw new Error("Malformed JSON-RPC response: missing result");
      }
      return body.result;
    } catch (err) {
      if (err instanceof JsonRpcExecutionError || err instanceof NodeSideRpcError || err instanceof ChainIdMismatchError) throw err;
      if (!parentSignal?.aborted) this.evict(url, this.restMs, method);
      throw err;
    } finally {
      cleanup();
    }
  }

  private async ensureChainId(url: string, timeoutMs: number, parentSignal?: AbortSignal): Promise<void> {
    if (this.verifiedChain.has(url)) return;
    const raw = await this.rawRpc(url, "eth_chainId", [], timeoutMs, parentSignal);
    const actual = parseChainId(raw, url);
    if (actual !== this.expectedChainId) {
      const err = new ChainIdMismatchError(url, this.expectedChainId, actual);
      this.evict(url, this.wrongChainRestMs, "eth_chainId", err);
      throw err;
    }
    this.verifiedChain.add(url);
  }

  private async callEndpoint<T>(url: string, method: string, params: unknown[], timeoutMs: number, parentSignal?: AbortSignal): Promise<T> {
    if (method === "eth_chainId") {
      const raw = await this.rawRpc(url, "eth_chainId", params, timeoutMs, parentSignal);
      const actual = parseChainId(raw, url);
      if (actual !== this.expectedChainId) {
        const err = new ChainIdMismatchError(url, this.expectedChainId, actual);
        this.evict(url, this.wrongChainRestMs, "eth_chainId", err);
        throw err;
      }
      this.verifiedChain.add(url);
      return raw as T;
    }
    await this.ensureChainId(url, timeoutMs, parentSignal);
    const result = await this.rawRpc(url, method, params, timeoutMs, parentSignal);
    this.checkConsistency(url, method, params, result);
    return result as T;
  }

  private inconsistent(url: string, method: string, message: string): never {
    this.evict(url, this.restMs, method);
    throw new BlockConsistencyError(url, method, message);
  }

  private noteHead(url: string, method: string, head: bigint): void {
    if (this.bestHead !== null && head + this.maxHeadLag < this.bestHead) {
      this.inconsistent(url, method, `head ${head} is more than ${this.maxHeadLag} blocks behind the highest head seen (${this.bestHead})`);
    }
    if (this.bestHead === null || head > this.bestHead) this.bestHead = head;
  }

  /** Reject answers that cannot be a consistent view of the expected chain. */
  private checkConsistency(url: string, method: string, params: unknown[], result: unknown): void {
    if (method === "eth_blockNumber") {
      const head = parseQuantity(result);
      if (head === null) this.inconsistent(url, method, `block number is not a canonical hex quantity: ${String(result)}`);
      this.noteHead(url, method, head);
      return;
    }
    if (method === "eth_getBlockByNumber" || method === "eth_getBlockByHash") {
      if (result === null || result === undefined) return; // unknown block is a valid answer
      if (typeof result !== "object") this.inconsistent(url, method, "block is not an object");
      const block = result as { number?: unknown; hash?: unknown };
      if (typeof block.hash !== "string" || !HASH_RE.test(block.hash)) {
        this.inconsistent(url, method, "block hash missing or malformed");
      }
      const num = parseQuantity(block.number);
      if (block.number !== null && block.number !== undefined && num === null) {
        this.inconsistent(url, method, "block number malformed");
      }
      const tag = params[0];
      if (method === "eth_getBlockByNumber" && typeof tag === "string") {
        if (QUANTITY_RE.test(tag) && num !== null && num !== BigInt(tag)) {
          this.inconsistent(url, method, `asked for block ${BigInt(tag)} but got block ${num}`);
        }
        if (tag === "latest" && num !== null) this.noteHead(url, method, num);
      }
      if (method === "eth_getBlockByHash" && typeof tag === "string" && tag.toLowerCase() !== (block.hash as string).toLowerCase()) {
        this.inconsistent(url, method, "returned block hash differs from the requested hash");
      }
      if (num !== null && this.bestHead !== null && num + REORG_DEPTH <= this.bestHead) {
        const key = num.toString();
        const seen = this.blockHashes.get(key);
        const hash = (block.hash as string).toLowerCase();
        if (seen !== undefined && seen !== hash) {
          this.inconsistent(url, method, `block ${key} hash ${hash} differs from hash ${seen} seen earlier`);
        }
        if (seen === undefined) {
          if (this.blockHashes.size >= 256) this.blockHashes.delete(this.blockHashes.keys().next().value as string);
          this.blockHashes.set(key, hash);
        }
      }
    }
  }

  async request<T = unknown>(method: string, params: unknown[] = []): Promise<T> {
    const start = this.now();
    const isLog = method === "eth_getLogs";
    const ordered = this.orderForRequest();
    const healthy = ordered.filter((u) => !this.isResting(u));
    const restingNonChain = ordered.filter((u) => this.isResting(u));

    const remainingTimeout = (): number => {
      if (isLog) return this.logTimeoutMs;
      const elapsed = this.now() - start;
      const left = this.budgetMs - elapsed;
      return Math.max(0, Math.min(this.quickTimeoutMs, left));
    };

    const attempts: Array<{ endpoint: string; error: string }> = [];
    let lastChainMismatch: ChainIdMismatchError | null = null;

    if (!isLog && healthy.length >= 2) {
      const winner = await this.raceEndpoints<T>(healthy, method, params, remainingTimeout, attempts, (m) => {
        lastChainMismatch = m;
      });
      if (winner.ok) return winner.value;
      if (winner.executionError) throw winner.executionError;
      for (const url of restingNonChain) {
        const wait = remainingTimeout();
        if (wait <= 0) break;
        try {
          return await this.callEndpoint<T>(url, method, params, wait);
        } catch (err) {
          if (err instanceof JsonRpcExecutionError) throw err;
          if (err instanceof ChainIdMismatchError) lastChainMismatch = err;
          attempts.push({ endpoint: url, error: (err as Error).message });
        }
      }
      if (lastChainMismatch && attempts.every((a) => a.error.includes("chainId"))) throw lastChainMismatch;
      throw new RpcGatewayError(method, attempts);
    }

    for (const url of ordered) {
      const wait = remainingTimeout();
      if (wait <= 0) break;
      try {
        return await this.callEndpoint<T>(url, method, params, wait);
      } catch (err) {
        if (err instanceof JsonRpcExecutionError) throw err;
        if (err instanceof ChainIdMismatchError) lastChainMismatch = err;
        attempts.push({ endpoint: url, error: (err as Error).message });
      }
    }

    if (lastChainMismatch && attempts.every((a) => a.error.includes("chainId"))) throw lastChainMismatch;
    throw new RpcGatewayError(method, attempts);
  }

  private raceEndpoints<T>(
    urls: readonly string[],
    method: string,
    params: unknown[],
    remainingTimeout: () => number,
    attempts: Array<{ endpoint: string; error: string }>,
    onMismatch: (err: ChainIdMismatchError) => void,
  ): Promise<{ ok: true; value: T } | { ok: false; executionError?: JsonRpcExecutionError }> {
    return new Promise((resolve) => {
      const raceCtrl = new AbortController();
      let settled = false;
      let launched = 0;
      let failed = 0;
      let nextIdx = 1;
      let hedgeTimer: ReturnType<typeof setTimeout> | undefined;
      // url -> launch order, for nodes still waiting on an answer
      const pending = new Map<string, number>();

      const finish = (res: { ok: true; value: T } | { ok: false; executionError?: JsonRpcExecutionError }) => {
        if (settled) return;
        settled = true;
        if (hedgeTimer) clearTimeout(hedgeTimer);
        raceCtrl.abort(new Error("race settled"));
        resolve(res);
      };

      // Stuck-node racing: bring in the NEXT candidate only, and arm the stall timer for the one after it.
      const launchNext = () => {
        if (hedgeTimer) {
          clearTimeout(hedgeTimer);
          hedgeTimer = undefined;
        }
        if (settled || nextIdx >= urls.length) return;
        const url = urls[nextIdx++]!;
        launch(url);
        if (!settled && nextIdx < urls.length) {
          hedgeTimer = setTimeout(launchNext, Math.max(1, this.hedgeDelayMs));
        }
      };

      const launch = (url: string) => {
        const order = launched++;
        const wait = remainingTimeout();
        if (wait <= 0) {
          failed++;
          attempts.push({ endpoint: url, error: "budget exhausted" });
          if (nextIdx >= urls.length && failed >= launched) finish({ ok: false });
          else launchNext();
          return;
        }
        pending.set(url, order);
        this.callEndpoint<T>(url, method, params, wait, raceCtrl.signal).then(
          (value) => {
            if (settled) return;
            pending.delete(url);
            // Nodes asked before this one that are still silent were slow: ask them last for a while.
            for (const [u, o] of pending) {
              if (o < order && method !== "eth_getLogs") {
                this.resting.set(u, Math.max(this.resting.get(u) ?? 0, this.now() + this.slowRestMs));
              }
            }
            finish({ ok: true, value });
          },
          (err: unknown) => {
            pending.delete(url);
            if (settled) return;
            if (err instanceof JsonRpcExecutionError) {
              finish({ ok: false, executionError: err });
              return;
            }
            if (err instanceof ChainIdMismatchError) onMismatch(err);
            attempts.push({ endpoint: url, error: (err as Error).message });
            failed++;
            // A node that failed is passed over at once: the next candidate starts now.
            if (nextIdx < urls.length) launchNext();
            else if (failed >= launched) finish({ ok: false });
          },
        );
      };

      launch(urls[0]!);
      if (!settled && urls.length > 1) {
        hedgeTimer = setTimeout(launchNext, Math.max(1, this.hedgeDelayMs));
      }
    });
  }

  /** Returns an EIP-1193 compatible client backed by this gateway. */
  eip1193(): Eip1193Request {
    return {
      request: ({ method, params }) => this.request(method, params ?? []),
    };
  }
}

export function createRpcGateway(opts: RpcGatewayOptions): RpcGateway {
  return new RpcGateway(opts);
}
