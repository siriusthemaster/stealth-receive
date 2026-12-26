/**
 * Verified read path for a stealth scanner (Colibri hybrid mode), 10 Dec 2026.
 *
 * Works with any EIP-1193 style client whose `request` returns only verified answers, for example
 * `new Colibri(colibriStealthScanConfig({ chainId: 1, rpcs: [ownRpc], proofStrategy: Strategy.VerifiedOnly }))`
 * or `colibri(colibriStealthScanConfig({ chainId: 1, rpcs: [ownRpc] }))` from `@kohaku-eth/provider`
 * (which defaults to `Strategy.VerifiedOnly`). This module has no dependency on Colibri itself.
 *
 * What it adds on top of the client:
 * 1. `colibriStealthScanConfig`: builds a Colibri / Kohaku provider config with
 *    `logs_completeness: true` on by default so silent announcement omission is rejected, not just
 *    forged logs.
 * 2. Announcement logs in two parts: older blocks are read with verified logs (every returned log is
 *    proven), the newest window is read with a completeness client in small chunks (proves that no
 *    announcement was left out). Completeness failed on chunks above 40 blocks in the 10 Dec tests,
 *    so the default chunk is 32.
 * 3. Prover capability handling: when a prover does not support `logs_completeness: true`, the
 *    scanner fails closed by default with an explicit warning and `completenessStatus: "unsupported-prover"`.
 *    Callers that opt into `allowCompletenessFallback: true` fall back to the verified-only client
 *    for unsupported-prover errors only (never for proof verification or omission rejections), with
 *    an explicit warning and `completenessStatus: "fallback-verified-only"`.
 * 4. Balance reads with decoys: the real address is shuffled among other stealth addresses (taken
 *    from the same scan first, fill after), so the RPC that serves eth_getProof sees a set,
 *    not one address. Decoys reduce the read leak, they do not remove it.
 *    Since 16 Dec 2026 the cover set is stable: every candidate is queried on every call and the
 *    fill addresses are derived from the complete candidate list and a secret fillSeed kept by the
 *    wallet, so two reads with the same candidates send the same set and subtracting two reads
 *    reveals nothing (before, the first want candidates were always picked, so the set difference of
 *    two reads was exactly the real addresses). Fill derived from public inputs alone would be
 *    computable by the RPC, so a read that needs fill without fillSeed fails before any request.
 * 5. Hard failure instead of silent fallback: a chunk that fails is reported in `failures`, non-array
 *    `eth_getLogs` responses are rejected, and failed ranges are never counted as complete.
 * 6. Clean telemetry: per-chunk outcome codes are tracked separately from latency, with no addresses,
 *    topics, keys, or RPC URLs logged.
 */
import { MAX_GETLOGS_BLOCKS } from "./paylinkscan.js";

export type Eip1193Request = { request(args: { method: string; params?: unknown[] }): Promise<unknown> };

export type VerifiedLog = {
  address: string;
  topics: string[];
  data: string;
  blockNumber?: string;
  transactionHash?: string;
};

export type ChunkFailure = { fromBlock: number; toBlock: number; complete: boolean; error: string };

export type CompletenessStatus =
  | "complete"
  | "partial"
  | "skipped"
  | "unsupported-prover"
  | "fallback-verified-only"
  | "failed";

export type VerifiedReadOutcomeCode =
  | "ok"
  | "invalid_response"
  | "completeness_unsupported"
  | "proof_or_rpc_error";

export type VerifiedReadTelemetryEvent = {
  phase: "verified" | "complete" | "fallback";
  outcome: VerifiedReadOutcomeCode;
  latencyMs: number;
  blockCount: number;
};

export type VerifiedReadTelemetrySummary = {
  outcomes: Record<VerifiedReadOutcomeCode, number>;
  totalLatencyMs: number;
};

export type ColibriScanConfigOptions<TStrategy = unknown> = {
  chainId?: number;
  rpcs?: string[];
  provers?: string[];
  proverMode?: "hybrid" | "remote" | "local";
  /** Defaults to true so omitted announcements are rejected by the prover. */
  logsCompleteness?: boolean;
  /** Defaults to true. */
  zkProof?: boolean;
  /**
   * Optional Colibri proofStrategy (for example `Strategy.VerifiedOnly`).
   * Omit when passing to `@kohaku-eth/provider`'s `colibri(...)` adapter, which defaults to
   * `Strategy.VerifiedOnly`.
   */
  proofStrategy?: TStrategy;
  fallbackProvider?: unknown;
};

export type ColibriScanConfig<TStrategy = unknown> = {
  chainId?: number;
  rpcs?: string[];
  provers?: string[];
  prover_mode: "hybrid" | "remote" | "local";
  logs_completeness: boolean;
  zk_proof: boolean;
  proofStrategy?: TStrategy;
  fallback_provider?: unknown;
};

/** Warning surfaced when a prover rejects `logs_completeness: true` as unsupported. */
export const COMPLETENESS_UNSUPPORTED_WARNING =
  "Prover does not support logs_completeness: true; silent announcement omission cannot be proven on these blocks.";

/**
 * Build a Colibri / `@kohaku-eth/provider` config for stealth announcement scanning.
 * Sets `logs_completeness: true` and `zk_proof: true` by default so a lying RPC cannot silently
 * omit stealth announcements without failing proof verification.
 */
export function colibriStealthScanConfig<TStrategy = unknown>(
  o: ColibriScanConfigOptions<TStrategy> = {},
): ColibriScanConfig<TStrategy> {
  const cfg: ColibriScanConfig<TStrategy> = {
    prover_mode: o.proverMode ?? "hybrid",
    logs_completeness: o.logsCompleteness ?? true,
    zk_proof: o.zkProof ?? true,
  };
  if (o.chainId !== undefined) cfg.chainId = o.chainId;
  if (o.rpcs !== undefined) cfg.rpcs = [...o.rpcs];
  if (o.provers !== undefined) cfg.provers = [...o.provers];
  if (o.proofStrategy !== undefined) cfg.proofStrategy = o.proofStrategy;
  if (o.fallbackProvider !== undefined) cfg.fallback_provider = o.fallbackProvider;
  return cfg;
}

const UNSUPPORTED_WORDS = /(?:unsupported|not supported|does not support|unknown|invalid|disabled|not enabled|not available)/i;
const PROOF_FAILURE_WORDS = /(?:proof failed|verification failed|invalid proof|mismatch|omitted|missing log|invalid length for list)/i;

/**
 * True when an error indicates the prover does not support `logs_completeness: true` rather than
 * a genuine proof verification failure or omitted-log rejection.
 */
export function isLogsCompletenessUnsupportedError(err: unknown): boolean {
  const msg = errText(err);
  if (PROOF_FAILURE_WORDS.test(msg)) return false;
  if (/logs_completeness/i.test(msg) && UNSUPPORTED_WORDS.test(msg)) return true;
  if (/completeness/i.test(msg) && UNSUPPORTED_WORDS.test(msg)) return true;
  return false;
}

export type VerifiedLogsResult = {
  logs: VerifiedLog[];
  /** Blocks whose logs are proven, and proven complete. */
  completeRange: [number, number] | null;
  /** Blocks whose returned logs are proven, but where a lying RPC could still have left one out. */
  verifiedOnlyRange: [number, number] | null;
  failures: ChunkFailure[];
  requests: { verified: number; complete: number };
  /** Explicit completeness outcome for the newest window. */
  completenessStatus: CompletenessStatus;
  /** Human-readable warnings (for example when a prover does not support logs_completeness). */
  warnings: string[];
  /** Separated outcome-code counts and total latency (no sensitive request fields). */
  telemetry: VerifiedReadTelemetrySummary;
};

export type VerifiedLogsOptions = {
  /** Client that returns verified logs (no completeness). */
  verified: Eip1193Request;
  /** Client created with logs_completeness: true. Omit to skip the complete window. */
  complete?: Eip1193Request;
  filter: { address: string; topics: (string | null)[] };
  fromBlock: number;
  toBlock: number;
  /** Newest blocks read with completeness. Default 256. */
  newestWindow?: number;
  /** Blocks per completeness request. Default 32 (40 worked, 48 and 64 failed on 10 Dec). */
  completeChunk?: number;
  /** Blocks per verified request for the older part. Default 500. */
  verifiedChunk?: number;
  /**
   * When true, if the `complete` client fails specifically because the prover does not support
   * `logs_completeness: true`, fall back to the `verified` client for that chunk and emit a
   * warning instead of failing closed. Never falls back on proof verification or omission errors.
   * Default false (fail closed).
   */
  allowCompletenessFallback?: boolean;
  /** Optional per-chunk telemetry hook (separated outcome code and latency, no sensitive data). */
  onChunkTelemetry?: (event: VerifiedReadTelemetryEvent) => void;
};

const hex = (n: number) => `0x${n.toString(16)}`;
const errText = (e: unknown) => String((e as Error)?.message ?? e).slice(0, 300);

function nowMs(): number {
  return typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now();
}

function dedupe(logs: VerifiedLog[]): VerifiedLog[] {
  const seen = new Set<string>();
  const out: VerifiedLog[] = [];
  for (const l of logs) {
    const k = `${l.transactionHash ?? ""}:${l.blockNumber ?? ""}:${l.topics.join(",")}:${l.data}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(l);
  }
  return out;
}

export async function readVerifiedAnnouncementLogs(o: VerifiedLogsOptions): Promise<VerifiedLogsResult> {
  if (!Number.isInteger(o.fromBlock) || !Number.isInteger(o.toBlock) || o.fromBlock < 0 || o.toBlock < o.fromBlock) {
    throw new Error(`bad block range ${o.fromBlock}..${o.toBlock}`);
  }
  const window = o.complete ? Math.max(0, o.newestWindow ?? 256) : 0;
  const cChunk = Math.max(1, Math.min(MAX_GETLOGS_BLOCKS, o.completeChunk ?? 32));
  const vChunk = Math.max(1, Math.min(MAX_GETLOGS_BLOCKS, o.verifiedChunk ?? 500));
  const newFrom = Math.max(o.fromBlock, o.toBlock - window + 1);
  const olderTo = window > 0 ? newFrom - 1 : o.toBlock;
  const logs: VerifiedLog[] = [];
  const failures: ChunkFailure[] = [];
  const warnings: string[] = [];
  const requests = { verified: 0, complete: 0 };
  const telemetry: VerifiedReadTelemetrySummary = {
    outcomes: { ok: 0, invalid_response: 0, completeness_unsupported: 0, proof_or_rpc_error: 0 },
    totalLatencyMs: 0,
  };

  const recordTelemetry = (phase: VerifiedReadTelemetryEvent["phase"], outcome: VerifiedReadOutcomeCode, startedAt: number, a: number, b: number) => {
    const latencyMs = Math.max(0, nowMs() - startedAt);
    telemetry.outcomes[outcome]++;
    telemetry.totalLatencyMs += latencyMs;
    o.onChunkTelemetry?.({ phase, outcome, latencyMs, blockCount: b - a + 1 });
  };

  const addWarning = (w: string) => {
    if (!warnings.includes(w)) warnings.push(w);
  };

  const fetchChunk = async (
    client: Eip1193Request,
    phase: VerifiedReadTelemetryEvent["phase"],
    a: number,
    b: number,
  ): Promise<{ ok: true; logs: VerifiedLog[] } | { ok: false; outcome: VerifiedReadOutcomeCode; error: string }> => {
    const started = nowMs();
    try {
      const raw = await client.request({ method: "eth_getLogs", params: [{ ...o.filter, fromBlock: hex(a), toBlock: hex(b) }] });
      if (!Array.isArray(raw)) {
        recordTelemetry(phase, "invalid_response", started, a, b);
        return { ok: false, outcome: "invalid_response", error: "eth_getLogs returned no list" };
      }
      recordTelemetry(phase, "ok", started, a, b);
      return { ok: true, logs: raw as VerifiedLog[] };
    } catch (e) {
      const outcome: VerifiedReadOutcomeCode =
        phase === "complete" && isLogsCompletenessUnsupportedError(e) ? "completeness_unsupported" : "proof_or_rpc_error";
      recordTelemetry(phase, outcome, started, a, b);
      return { ok: false, outcome, error: errText(e) };
    }
  };

  let verifiedOk = true;
  for (let a = o.fromBlock; a <= olderTo; a += vChunk) {
    const b = Math.min(a + vChunk - 1, olderTo);
    requests.verified++;
    const res = await fetchChunk(o.verified, "verified", a, b);
    if (res.ok) logs.push(...res.logs);
    else {
      verifiedOk = false;
      failures.push({ fromBlock: a, toBlock: b, complete: false, error: res.error });
    }
  }

  // Complete window: only the unbroken run of proven chunks ending at toBlock counts as complete.
  let completeFrom: number | null = null;
  let sawUnsupported = false;
  let usedFallback = false;
  let fallbackAllOk = true;
  let allCompleteOk = true;

  if (window > 0 && o.complete) {
    const results: { a: number; b: number; ok: boolean }[] = [];
    for (let a = newFrom; a <= o.toBlock; a += cChunk) {
      const b = Math.min(a + cChunk - 1, o.toBlock);
      requests.complete++;
      const res = await fetchChunk(o.complete, "complete", a, b);
      if (res.ok) {
        logs.push(...res.logs);
        results.push({ a, b, ok: true });
        continue;
      }

      allCompleteOk = false;
      if (res.outcome === "completeness_unsupported") {
        sawUnsupported = true;
        addWarning(COMPLETENESS_UNSUPPORTED_WARNING);
        if (o.allowCompletenessFallback) {
          usedFallback = true;
          requests.verified++;
          const fb = await fetchChunk(o.verified, "fallback", a, b);
          if (fb.ok) {
            logs.push(...fb.logs);
            results.push({ a, b, ok: false });
            continue;
          }
          fallbackAllOk = false;
          failures.push({ fromBlock: a, toBlock: b, complete: false, error: fb.error });
          results.push({ a, b, ok: false });
          continue;
        }
      }

      failures.push({ fromBlock: a, toBlock: b, complete: true, error: res.error });
      results.push({ a, b, ok: false });
    }
    for (let i = results.length - 1; i >= 0 && results[i]!.ok; i--) completeFrom = results[i]!.a;
  }

  const completeRange: [number, number] | null = completeFrom === null ? null : [completeFrom, o.toBlock];
  let verifiedOnlyRange: [number, number] | null = null;
  if (usedFallback && fallbackAllOk && verifiedOk && completeRange === null && failures.length === 0) {
    verifiedOnlyRange = [o.fromBlock, o.toBlock];
  } else if (olderTo >= o.fromBlock && verifiedOk && failures.every((f) => f.complete)) {
    verifiedOnlyRange = [o.fromBlock, olderTo];
  }

  let completenessStatus: CompletenessStatus;
  if (window === 0 || !o.complete) {
    completenessStatus = "skipped";
  } else if (allCompleteOk) {
    completenessStatus = "complete";
  } else if (completeRange !== null) {
    completenessStatus = "partial";
  } else if (usedFallback) {
    completenessStatus = "fallback-verified-only";
  } else if (sawUnsupported) {
    completenessStatus = "unsupported-prover";
  } else {
    completenessStatus = "failed";
  }

  return {
    logs: dedupe(logs),
    completeRange,
    verifiedOnlyRange,
    failures,
    requests,
    completenessStatus,
    warnings,
    telemetry,
  };
}

export type DecoyBalanceOptions = {
  client: Eip1193Request;
  /** The addresses we really want to read. */
  addresses: string[];
  /**
   * Candidate decoys (other stealth addresses from the same scan). All of them are queried on every
   * call, so pass the same list on every read of the same wallet: the queried set then does not
   * depend on which real address is read.
   */
  candidates?: string[];
  /** Minimum decoys per real address. Default 7. More are used when there are more candidates. */
  decoysPerAddress?: number;
  block?: string;
  /** Random source, injectable for tests. Must return a value in [0, 1). */
  random?: () => number;
  /**
   * Secret kept by the wallet across reads (for example 32 random bytes generated once and stored).
   * Required when there are fewer candidates than the minimum: the fill addresses are derived from
   * it, the complete candidate list and the fill index, so they are stable across reads and cannot
   * be computed by the RPC. Never send or log it. A string is used as UTF-8, bytes as they are.
   */
  fillSeed?: string | Uint8Array;
  /**
   * Fill address used when there are fewer candidates than the minimum, injectable for tests.
   * Overrides fillSeed. An injected generator that returns fresh addresses on each call brings back
   * linkability. It must be able to return distinct addresses: after 64 rejected outputs in a row
   * (duplicates, real or candidate addresses) the read fails with an error.
   */

  randomAddress?: () => string;
};

export type DecoyBalanceResult = {
  balances: Record<string, bigint | null>;
  errors: Record<string, string>;
  /** Every address sent to the client, in the order sent. */
  queried: string[];
  decoysFromScan: number;
  decoysRandom: number;
};

/** Uniform float in [0, 1) from the platform CSPRNG (53 random bits). Used for the decoy shuffle so the order is not predictable. */
export function secureRandom(): number {
  const w = new Uint32Array(2);
  globalThis.crypto.getRandomValues(w);
  return ((w[0]! >>> 5) * 67108864 + (w[1]! >>> 6)) / 9007199254740992;
}

const MAX_FILL_REJECTS = 64;

function seedBytes(seed: string | Uint8Array): Uint8Array {
  return typeof seed === "string" ? new TextEncoder().encode(seed) : seed;
}

/**
 * Fill address from HMAC-SHA-256 keyed with the wallet's secret fillSeed, over the complete sorted
 * candidate list (real addresses included, so the input does not depend on which one is read) and an
 * index. First 20 bytes. Stable across calls, not computable without the seed.
 */
async function derivedFillAddress(seed: Uint8Array, candidates: string[], index: number): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey("raw", seed as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const msg = new TextEncoder().encode("stealth-receive/decoy-fill/v2|" + candidates.join(",") + "|" + index);
  const h = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, msg));
  return "0x" + Array.from(h.slice(0, 20), (x) => x.toString(16).padStart(2, "0")).join("");
}

export async function readBalancesWithDecoys(o: DecoyBalanceOptions): Promise<DecoyBalanceResult> {
  const rnd = o.random ?? secureRandom;
  const real = [...new Set(o.addresses.map((a) => a.toLowerCase()))];
  const want = Math.max(0, o.decoysPerAddress ?? 7) * real.length;
  // Stable cover set: every candidate, on every call. Picking a subset (previously the first
  // want candidates) made the decoys identical across reads, so the set difference of two reads
  // isolated the real addresses. Querying the whole pool makes the queried set
  // pool union real addresses, the same whichever real address is read, as long as the real
  // addresses are in the pool or are read together every time.
  const allCandidates = [...new Set((o.candidates ?? []).map((a) => a.toLowerCase()))].sort();
  const pool = allCandidates.filter((a) => !real.includes(a));
  const decoys = [...pool];
  const decoysFromScan = decoys.length;
  const seed = o.fillSeed === undefined ? undefined : seedBytes(o.fillSeed);
  if (decoys.length < want && !o.randomAddress && (!seed || seed.length === 0)) {
    throw new Error("readBalancesWithDecoys: fewer candidates than the minimum decoy count, so fill addresses are needed; pass fillSeed (a secret the wallet keeps across reads) or more candidates. No request was sent.");
  }
  const taken = new Set([...real, ...decoys]);
  let rejects = 0;
  for (let i = 0; decoys.length < want; i++) {
    const a = (o.randomAddress ? o.randomAddress() : await derivedFillAddress(seed!, allCandidates, i)).toLowerCase();
    if (taken.has(a)) {
      if (++rejects > MAX_FILL_REJECTS) {
        throw new Error("readBalancesWithDecoys: the fill address generator returned " + MAX_FILL_REJECTS + " duplicate, real or candidate addresses in a row and cannot fill the decoys. No request was sent.");
      }
      continue;
    }
    rejects = 0;
    taken.add(a);
    decoys.push(a);
  }
  const queried = [...real, ...decoys];
  for (let i = queried.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1));
    [queried[i], queried[j]] = [queried[j]!, queried[i]!];
  }
  const settled = await Promise.allSettled(queried.map((a) => o.client.request({ method: "eth_getBalance", params: [a, o.block ?? "latest"] })));
  const balances: Record<string, bigint | null> = {};
  const errors: Record<string, string> = {};
  for (const a of real) {
    const r = settled[queried.indexOf(a)]!;
    if (r.status === "fulfilled") balances[a] = BigInt(String(r.value));
    else {
      balances[a] = null;
      errors[a] = errText(r.reason);
    }
  }
  return { balances, errors, queried, decoysFromScan, decoysRandom: decoys.length - decoysFromScan };
}
