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
 *    from the same scan first, random fill after), so the RPC that serves eth_getProof sees a set,
 *    not one address. Decoys reduce the read leak, they do not remove it.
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
  /** Candidate decoys, best first (other stealth addresses from the same scan). */
  candidates?: string[];
  /** Decoys per real address. Default 7. */
  decoysPerAddress?: number;
  block?: string;
  /** Random source, injectable for tests. Must return a value in [0, 1). */
  random?: () => number;
  /** Random 20 byte address, injectable for tests. */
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

function defaultRandomAddress(): string {
  const b = new Uint8Array(20);
  globalThis.crypto.getRandomValues(b);
  return `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;
}

export async function readBalancesWithDecoys(o: DecoyBalanceOptions): Promise<DecoyBalanceResult> {
  const rnd = o.random ?? Math.random;
  const mkAddr = o.randomAddress ?? defaultRandomAddress;
  const real = [...new Set(o.addresses.map((a) => a.toLowerCase()))];
  const want = Math.max(0, o.decoysPerAddress ?? 7) * real.length;
  const pool = [...new Set((o.candidates ?? []).map((a) => a.toLowerCase()))].filter((a) => !real.includes(a));
  const decoys = pool.slice(0, want);
  const decoysFromScan = decoys.length;
  while (decoys.length < want) decoys.push(mkAddr().toLowerCase());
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
  return { balances, errors, queried, decoysFromScan, decoysRandom: want - decoysFromScan };
}
