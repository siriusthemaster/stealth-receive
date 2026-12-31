/**
 * Verified read path for a stealth scanner (Colibri hybrid mode), 10 Dec 2026.
 *
 * Works with any EIP-1193 style client whose `request` returns only verified answers, for example
 * `new Colibri({ prover_mode: "hybrid", rpcs: [ownRpc], proofStrategy: Strategy.VerifiedOnly })`
 * from @corpus-core/colibri-stateless. This module has no dependency on Colibri itself.
 *
 * What it adds on top of the client:
 * 1. Announcement logs in two parts: older blocks are read with verified logs (every returned log is
 *    proven), the newest window is read with a completeness client in small chunks (proves that no
 *    announcement was left out). Completeness failed on chunks above 40 blocks in the 10 Dec tests,
 *    so the default chunk is 32.
 * 2. Balance reads with decoys: the real address is shuffled among other stealth addresses (taken
 *    from the same scan first, fill after), so the RPC that serves eth_getProof sees a set,
 *    not one address. Decoys reduce the read leak, they do not remove it.
 *    Since 16 Dec 2026 the cover set is stable: every candidate is queried on every call and the
 *    fill addresses are derived from the complete candidate list and a secret fillSeed kept by the
 *    wallet, so two reads with the same candidates send the same set and subtracting two reads
 *    reveals nothing (before, the first want candidates were always picked, so the set difference of
 *    two reads was exactly the real addresses). Fill derived from public inputs alone would be
 *    computable by the RPC, so a read that needs fill without fillSeed fails before any request.
 * 3. Hard failure instead of silent fallback: a chunk that fails is reported in `failures`, and the
 *    range it covers is never counted as complete.
 */

export type Eip1193Request = { request(args: { method: string; params?: unknown[] }): Promise<unknown> };

export type VerifiedLog = {
  address: string;
  topics: string[];
  data: string;
  blockNumber?: string;
  transactionHash?: string;
};

export type ChunkFailure = { fromBlock: number; toBlock: number; complete: boolean; error: string };

export type VerifiedLogsResult = {
  logs: VerifiedLog[];
  /** Blocks whose logs are proven, and proven complete. */
  completeRange: [number, number] | null;
  /** Blocks whose returned logs are proven, but where a lying RPC could still have left one out. */
  verifiedOnlyRange: [number, number] | null;
  failures: ChunkFailure[];
  requests: { verified: number; complete: number };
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
};

const hex = (n: number) => `0x${n.toString(16)}`;
const errText = (e: unknown) => String((e as Error)?.message ?? e).slice(0, 300);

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
  const cChunk = Math.max(1, o.completeChunk ?? 32);
  const vChunk = Math.max(1, o.verifiedChunk ?? 500);
  const newFrom = Math.max(o.fromBlock, o.toBlock - window + 1);
  const olderTo = window > 0 ? newFrom - 1 : o.toBlock;
  const logs: VerifiedLog[] = [];
  const failures: ChunkFailure[] = [];
  const requests = { verified: 0, complete: 0 };

  let verifiedOk = true;
  for (let a = o.fromBlock; a <= olderTo; a += vChunk) {
    const b = Math.min(a + vChunk - 1, olderTo);
    requests.verified++;
    try {
      logs.push(...((await o.verified.request({ method: "eth_getLogs", params: [{ ...o.filter, fromBlock: hex(a), toBlock: hex(b) }] })) as VerifiedLog[]));
    } catch (e) {
      verifiedOk = false;
      failures.push({ fromBlock: a, toBlock: b, complete: false, error: errText(e) });
    }
  }

  // Complete window: only the unbroken run of proven chunks ending at toBlock counts as complete.
  let completeFrom: number | null = null;
  if (window > 0 && o.complete) {
    const results: { a: number; b: number; ok: boolean }[] = [];
    for (let a = newFrom; a <= o.toBlock; a += cChunk) {
      const b = Math.min(a + cChunk - 1, o.toBlock);
      requests.complete++;
      try {
        logs.push(...((await o.complete.request({ method: "eth_getLogs", params: [{ ...o.filter, fromBlock: hex(a), toBlock: hex(b) }] })) as VerifiedLog[]));
        results.push({ a, b, ok: true });
      } catch (e) {
        failures.push({ fromBlock: a, toBlock: b, complete: true, error: errText(e) });
        results.push({ a, b, ok: false });
      }
    }
    for (let i = results.length - 1; i >= 0 && results[i]!.ok; i--) completeFrom = results[i]!.a;
  }

  const completeRange: [number, number] | null = completeFrom === null ? null : [completeFrom, o.toBlock];
  const verifiedOnlyRange: [number, number] | null =
    olderTo >= o.fromBlock && verifiedOk && failures.every((f) => f.complete) ? [o.fromBlock, olderTo] : null;
  return { logs: dedupe(logs), completeRange, verifiedOnlyRange, failures, requests };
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

/**
 * The balance in one eth_getBalance answer, or null when it carries none. `BigInt(String(answer))` is not enough: it
 * reads "" and [] as 0, which shows a funded address as empty, and throws on null and "0x".
 */
function balanceOf(answer: unknown): bigint | null {
  if (typeof answer === "bigint") return answer >= 0n ? answer : null;
  if (typeof answer === "number") return Number.isSafeInteger(answer) && answer >= 0 ? BigInt(answer) : null;
  return typeof answer === "string" && /^(0x[0-9a-f]+|[0-9]+)$/i.test(answer) ? BigInt(answer) : null;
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
    balances[a] = r.status === "fulfilled" ? balanceOf(r.value) : null;
    if (r.status === "rejected") errors[a] = errText(r.reason);
    else if (balances[a] === null) errors[a] = "eth_getBalance returned no usable balance";
  }
  return { balances, errors, queried, decoysFromScan, decoysRandom: decoys.length - decoysFromScan };
}
