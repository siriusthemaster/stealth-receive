import test from "node:test";
import assert from "node:assert/strict";
import {
  COMPLETENESS_UNSUPPORTED_WARNING,
  colibriStealthScanConfig,
  isLogsCompletenessUnsupportedError,
  readBalancesWithDecoys,
  readVerifiedAnnouncementLogs,
  type Eip1193Request,
  type VerifiedReadTelemetryEvent,
} from "../src/index.ts";

const F = { address: "0x55649E01B5Df198D18D95b5cc5051630cfD45564", topics: ["0x5f0eab8057630ba7676c49b4f21a0231414e79474595be8e4c432fbf6bf0f4e7"] };
const log = (b: number) => ({ address: F.address, topics: [F.topics[0]!], data: "0x", blockNumber: `0x${b.toString(16)}`, transactionHash: `0x${b.toString(16).padStart(64, "0")}` });

function client(opts: { failAt?: number[]; logsAt?: number[]; calls?: [number, number][] }): Eip1193Request {
  return {
    async request({ params }) {
      const p = (params as { fromBlock: string; toBlock: string }[])[0]!;
      const a = Number(p.fromBlock), b = Number(p.toBlock);
      opts.calls?.push([a, b]);
      if ((opts.failAt ?? []).some((x) => x >= a && x <= b)) throw new Error(`.sync_data.blocks.transactionProof: Invalid length for list at ${a}`);
      return (opts.logsAt ?? []).filter((x) => x >= a && x <= b).map(log);
    },
  };
}

test("older part verified, newest window complete in 32 block chunks", async () => {
  const vc: [number, number][] = [], cc: [number, number][] = [];
  const r = await readVerifiedAnnouncementLogs({
    verified: client({ logsAt: [1000, 1700], calls: vc }),
    complete: client({ logsAt: [1990], calls: cc }),
    filter: F, fromBlock: 1000, toBlock: 2000, newestWindow: 64, verifiedChunk: 500,
  });
  assert.equal(r.logs.length, 3);
  assert.deepEqual(r.completeRange, [1937, 2000]);
  assert.deepEqual(r.verifiedOnlyRange, [1000, 1936]);
  assert.deepEqual(cc, [[1937, 1968], [1969, 2000]]);
  assert.deepEqual(vc, [[1000, 1499], [1500, 1936]]);
  assert.deepEqual(r.requests, { verified: 2, complete: 2 });
});

test("a failed complete chunk is reported and the complete range starts after it", async () => {
  const r = await readVerifiedAnnouncementLogs({
    verified: client({}), complete: client({ failAt: [1950] }),
    filter: F, fromBlock: 1000, toBlock: 2000, newestWindow: 96,
  });
  assert.equal(r.failures.length, 1);
  assert.equal(r.failures[0]!.complete, true);
  assert.match(r.failures[0]!.error, /Invalid length for list/);
  assert.deepEqual(r.completeRange, [1969, 2000]);
});

test("newest chunk failing means no complete range at all", async () => {
  const r = await readVerifiedAnnouncementLogs({
    verified: client({}), complete: client({ failAt: [2000] }),
    filter: F, fromBlock: 1000, toBlock: 2000, newestWindow: 64,
  });
  assert.equal(r.completeRange, null);
});

test("a failed verified chunk clears the verified range, never silently passes", async () => {
  const r = await readVerifiedAnnouncementLogs({
    verified: client({ failAt: [1200] }), filter: F, fromBlock: 1000, toBlock: 2000,
  });
  assert.equal(r.verifiedOnlyRange, null);
  assert.equal(r.completeRange, null);
  assert.equal(r.failures.length, 1);
});

test("without a completeness client everything is verified only", async () => {
  const r = await readVerifiedAnnouncementLogs({ verified: client({ logsAt: [1500] }), filter: F, fromBlock: 1000, toBlock: 2000 });
  assert.deepEqual(r.verifiedOnlyRange, [1000, 2000]);
  assert.equal(r.completeRange, null);
  assert.equal(r.logs.length, 1);
});

test("duplicate logs from overlapping pages are returned once", async () => {
  const dup: Eip1193Request = { async request() { return [log(5), log(5)]; } };
  const r = await readVerifiedAnnouncementLogs({ verified: dup, filter: F, fromBlock: 0, toBlock: 10 });
  assert.equal(r.logs.length, 1);
});

test("bad range throws", async () => {
  await assert.rejects(readVerifiedAnnouncementLogs({ verified: client({}), filter: F, fromBlock: 10, toBlock: 5 }), /bad block range/);
});

const OWN = "0x" + "aa".repeat(20);
test("balance read hides the real address among decoys, scan decoys first", async () => {
  const seen: string[] = [];
  const c: Eip1193Request = { async request({ params }) { const a = (params as string[])[0]!; seen.push(a); return a === OWN ? "0x2386f26fc10000" : "0x0"; } };
  const cands = ["0x" + "01".repeat(20), "0x" + "02".repeat(20), OWN];
  let n = 0;
  const r = await readBalancesWithDecoys({ client: c, addresses: [OWN.toUpperCase().replace("0X", "0x")], candidates: cands, decoysPerAddress: 4, randomAddress: () => "0x" + (++n).toString(16).padStart(40, "f") });
  assert.equal(r.queried.length, 5);
  assert.equal(r.decoysFromScan, 2);
  assert.equal(r.decoysRandom, 2);
  assert.equal(r.balances[OWN], 10n ** 16n);
  assert.deepEqual([...seen].sort(), [...r.queried].sort());
});

test("balance errors are reported per real address, decoy errors are ignored", async () => {
  const c: Eip1193Request = { async request({ params }) { const a = (params as string[])[0]!; if (a === OWN) throw new Error("proof failed"); return "0x1"; } };
  const r = await readBalancesWithDecoys({ client: c, addresses: [OWN], decoysPerAddress: 3, fillSeed: SEED });
  assert.equal(r.balances[OWN], null);
  assert.match(r.errors[OWN]!, /proof failed/);
  assert.equal(r.queried.length, 4);
});

test("shuffle is deterministic with an injected random source", async () => {
  const c: Eip1193Request = { async request() { return "0x0"; } };
  const mk = () => readBalancesWithDecoys({ client: c, addresses: [OWN], candidates: ["0x" + "01".repeat(20), "0x" + "02".repeat(20), "0x" + "03".repeat(20)], decoysPerAddress: 3, random: () => 0 });
  assert.deepEqual((await mk()).queried, (await mk()).queried);
  assert.notEqual((await mk()).queried[0], OWN);
});

test("default shuffle uses crypto.getRandomValues, not Math.random", async () => {
  const c: Eip1193Request = { async request() { return "0x0"; } };
  const origMath = Math.random;
  const g = globalThis.crypto;
  const origGet = g.getRandomValues.bind(g);
  let cryptoCalls = 0;
  Math.random = () => { throw new Error("Math.random must not be used"); };
  Object.defineProperty(g, "getRandomValues", { configurable: true, value: (a: any) => { cryptoCalls++; return origGet(a); } });
  try {
    const r = await readBalancesWithDecoys({ client: c, addresses: [OWN], candidates: ["0x" + "01".repeat(20), "0x" + "02".repeat(20)], decoysPerAddress: 2 });
    assert.equal(r.queried.length, 3);
    assert.ok(cryptoCalls > 0);
  } finally {
    Math.random = origMath;
    Object.defineProperty(g, "getRandomValues", { configurable: true, value: origGet });
  }
});

test("secureRandom returns floats in [0, 1)", async () => {
  const { secureRandom } = await import("../src/verifiedread.ts");
  for (let i = 0; i < 1000; i++) { const x = secureRandom(); assert.ok(x >= 0 && x < 1); }
});

const SEED = "test-wallet-fill-seed-not-a-real-secret";

const bal: Eip1193Request = { async request() { return "0x0"; } };
const addrN = (i: number) => "0x" + i.toString(16).padStart(40, "0");
const key = (xs: string[]) => [...new Set(xs)].sort().join(",");
const POOL20 = Array.from({ length: 20 }, (_, i) => addrN(i + 1));

test("negative: two reads of different real addresses with the same candidates send the same set (intersection attack)", async () => {
  // Reporter model: stable 20 address pool, 7 decoys. Old code always took pool.slice(0, 7),
  // so the decoys of both reads were identical and the set difference was exactly the real addresses.
  const a = await readBalancesWithDecoys({ client: bal, addresses: [POOL20[12]!], candidates: POOL20 });
  const b = await readBalancesWithDecoys({ client: bal, addresses: [POOL20[17]!], candidates: POOL20 });
  assert.equal(key(a.queried), key(b.queried));
  assert.equal(a.queried.length, 20);
});

test("negative: the queried set does not depend on the order of the candidates", async () => {
  const a = await readBalancesWithDecoys({ client: bal, addresses: [POOL20[3]!], candidates: POOL20 });
  const b = await readBalancesWithDecoys({ client: bal, addresses: [POOL20[3]!], candidates: [...POOL20].reverse() });
  assert.equal(key(a.queried), key(b.queried));
});

test("negative: repeated reads of the same address with no candidates use the same fill addresses", async () => {
  const a = await readBalancesWithDecoys({ client: bal, addresses: [OWN], decoysPerAddress: 7, fillSeed: SEED });
  const b = await readBalancesWithDecoys({ client: bal, addresses: [OWN], decoysPerAddress: 7, fillSeed: SEED });
  assert.equal(key(a.queried), key(b.queried));
  assert.equal(a.decoysRandom, 7);
});

test("a pool larger than the minimum is queried in full, a short pool is padded to the minimum", async () => {
  const big = await readBalancesWithDecoys({ client: bal, addresses: [POOL20[0]!], candidates: POOL20, decoysPerAddress: 3 });
  assert.equal(big.decoysFromScan, 19);
  assert.equal(big.decoysRandom, 0);
  const small = await readBalancesWithDecoys({ client: bal, addresses: [POOL20[0]!], candidates: POOL20.slice(0, 3), decoysPerAddress: 7, fillSeed: SEED });
  assert.equal(small.decoysFromScan, 2);
  assert.equal(small.decoysRandom, 5);
  assert.equal(new Set(small.queried).size, 8);
  assert.ok(small.queried.every((x) => /^0x[0-9a-f]{40}$/.test(x)));
});

test("negative: a padded read without fillSeed fails before any request instead of sending publicly computable fill", async () => {
  let calls = 0;
  const c: Eip1193Request = { async request() { calls++; return "0x0"; } };
  await assert.rejects(readBalancesWithDecoys({ client: c, addresses: [OWN], decoysPerAddress: 7 }), /fillSeed/);
  await assert.rejects(readBalancesWithDecoys({ client: c, addresses: [POOL20[0]!], candidates: POOL20.slice(0, 3), decoysPerAddress: 7, fillSeed: "" }), /fillSeed/);
  assert.equal(calls, 0);
  // enough candidates: no fill needed, no seed needed
  const ok = await readBalancesWithDecoys({ client: c, addresses: [POOL20[0]!], candidates: POOL20, decoysPerAddress: 7 });
  assert.equal(ok.queried.length, 20);
});

test("negative: default fill cannot be recomputed from public inputs", async () => {
  const r = await readBalancesWithDecoys({ client: bal, addresses: [OWN], decoysPerAddress: 7, fillSeed: SEED });
  const fill = r.queried.filter((x) => x !== OWN);
  assert.equal(fill.length, 7);
  // what an observing RPC could compute without the seed: plain SHA-256 of the public derivation input
  const pub: string[] = [];
  for (let i = 0; i < 7; i++) {
    const h = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("stealth-receive/decoy-fill/v1||" + i)));
    pub.push("0x" + Array.from(h.slice(0, 20), (x) => x.toString(16).padStart(2, "0")).join(""));
    const h2 = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("stealth-receive/decoy-fill/v2||" + i)));
    pub.push("0x" + Array.from(h2.slice(0, 20), (x) => x.toString(16).padStart(2, "0")).join(""));
  }
  assert.ok(fill.every((x) => !pub.includes(x)));
  // a different wallet secret gives different fill
  const other = await readBalancesWithDecoys({ client: bal, addresses: [OWN], decoysPerAddress: 7, fillSeed: SEED + "-other" });
  assert.notEqual(key(other.queried), key(r.queried));
  // bytes and the same bytes as a string are both accepted
  const bytes = await readBalancesWithDecoys({ client: bal, addresses: [OWN], decoysPerAddress: 7, fillSeed: new TextEncoder().encode(SEED) });
  assert.equal(key(bytes.queried), key(r.queried));
});

test("negative: on a short pool the fill does not depend on which candidate is the real address", async () => {
  // CodeRabbit: candidates [A,B,C], 7 decoys. Deriving fill from the candidates minus the real
  // address gave different padding for reading A and reading B.
  const abc = POOL20.slice(0, 3);
  const a = await readBalancesWithDecoys({ client: bal, addresses: [abc[0]!], candidates: abc, decoysPerAddress: 7, fillSeed: SEED });
  const b = await readBalancesWithDecoys({ client: bal, addresses: [abc[1]!], candidates: [...abc].reverse(), decoysPerAddress: 7, fillSeed: SEED });
  assert.equal(key(a.queried), key(b.queried));
  assert.equal(a.queried.length, 8);
});

test("an injected fill generator that repeats an address fails with an error instead of looping", async () => {
  let calls = 0;
  const c: Eip1193Request = { async request() { calls++; return "0x0"; } };
  const B = "0x" + "0b".repeat(20);
  await assert.rejects(readBalancesWithDecoys({ client: c, addresses: [OWN], decoysPerAddress: 2, randomAddress: () => B }), /cannot fill the decoys/);
  await assert.rejects(readBalancesWithDecoys({ client: c, addresses: [OWN], decoysPerAddress: 2, randomAddress: () => OWN }), /cannot fill the decoys/);
  assert.equal(calls, 0);
});

test("colibriStealthScanConfig enables logs_completeness: true and zk_proof: true by default", () => {
  const cfg = colibriStealthScanConfig({ chainId: 1, rpcs: ["https://rpc.example"] });
  assert.equal(cfg.logs_completeness, true);
  assert.equal(cfg.zk_proof, true);
  assert.equal(cfg.prover_mode, "hybrid");
  assert.equal(cfg.chainId, 1);
  assert.deepEqual(cfg.rpcs, ["https://rpc.example"]);
  assert.equal("proofStrategy" in cfg, false);

  const custom = colibriStealthScanConfig({
    chainId: 1,
    proofStrategy: "VerifiedOnly",
    logsCompleteness: false,
    proverMode: "remote",
  });
  assert.equal(custom.logs_completeness, false);
  assert.equal(custom.proofStrategy, "VerifiedOnly");
  assert.equal(custom.prover_mode, "remote");
});

test("isLogsCompletenessUnsupportedError distinguishes unsupported prover from proof failure", () => {
  assert.equal(isLogsCompletenessUnsupportedError(new Error("prover does not support logs_completeness")), true);
  assert.equal(isLogsCompletenessUnsupportedError(new Error("logs_completeness: unknown config option")), true);
  assert.equal(isLogsCompletenessUnsupportedError(new Error("completeness proofs are not enabled on this prover")), true);
  assert.equal(isLogsCompletenessUnsupportedError(new Error(".sync_data.blocks.transactionProof: Invalid length for list")), false);
  assert.equal(isLogsCompletenessUnsupportedError(new Error("proof verification failed: omitted log in block 2000")), false);
  assert.equal(isLogsCompletenessUnsupportedError(new Error("request timeout")), false);
});

test("unsupported prover fails closed by default with explicit warning and unsupported-prover status", async () => {
  const unsupported: Eip1193Request = {
    async request() {
      throw new Error("prover does not support logs_completeness");
    },
  };
  const r = await readVerifiedAnnouncementLogs({
    verified: client({ logsAt: [1000, 1990] }),
    complete: unsupported,
    filter: F,
    fromBlock: 1000,
    toBlock: 2000,
    newestWindow: 64,
  });
  assert.equal(r.completenessStatus, "unsupported-prover");
  assert.equal(r.completeRange, null);
  assert.deepEqual(r.verifiedOnlyRange, [1000, 1936]);
  assert.deepEqual(r.warnings, [COMPLETENESS_UNSUPPORTED_WARNING]);
  assert.equal(r.failures.length, 2);
  assert.equal(r.telemetry.outcomes.completeness_unsupported, 2);
});

test("allowCompletenessFallback: true falls back to verified-only with warning when prover lacks completeness", async () => {
  const unsupported: Eip1193Request = {
    async request() {
      throw new Error("prover does not support logs_completeness");
    },
  };
  const events: VerifiedReadTelemetryEvent[] = [];
  const r = await readVerifiedAnnouncementLogs({
    verified: client({ logsAt: [1000, 1990] }),
    complete: unsupported,
    filter: F,
    fromBlock: 1000,
    toBlock: 2000,
    newestWindow: 64,
    allowCompletenessFallback: true,
    onChunkTelemetry: (e) => events.push(e),
  });
  assert.equal(r.completenessStatus, "fallback-verified-only");
  assert.equal(r.completeRange, null);
  assert.deepEqual(r.verifiedOnlyRange, [1000, 2000]);
  assert.equal(r.logs.length, 2);
  assert.equal(r.failures.length, 0);
  assert.deepEqual(r.warnings, [COMPLETENESS_UNSUPPORTED_WARNING]);
  assert.equal(r.telemetry.outcomes.completeness_unsupported, 2);
  assert.equal(events.filter((e) => e.phase === "fallback" && e.outcome === "ok").length, 2);
  assert.ok(r.telemetry.totalLatencyMs >= 0);
  // Telemetry contains no addresses, topics, or keys
  for (const e of events) {
    assert.deepEqual(Object.keys(e).sort(), ["blockCount", "latencyMs", "outcome", "phase"]);
  }
});

test("allowCompletenessFallback: true NEVER falls back on a proof/omission rejection", async () => {
  const proofFail: Eip1193Request = {
    async request() {
      throw new Error("proof verification failed: omitted log in block 1990");
    },
  };
  const vc: [number, number][] = [];
  const r = await readVerifiedAnnouncementLogs({
    verified: client({ logsAt: [1000, 1990], calls: vc }),
    complete: proofFail,
    filter: F,
    fromBlock: 1000,
    toBlock: 2000,
    newestWindow: 64,
    allowCompletenessFallback: true,
  });
  assert.equal(r.completenessStatus, "failed");
  assert.equal(r.completeRange, null);
  assert.equal(r.warnings.length, 0);
  assert.equal(r.failures.length, 2);
  assert.equal(r.telemetry.outcomes.proof_or_rpc_error, 2);
  // Verified client was never called for the newest window [1937..2000]
  assert.ok(vc.every(([, b]) => b <= 1936));
});

test("non-array eth_getLogs response is rejected as invalid_response failure", async () => {
  const bad: Eip1193Request = {
    async request() {
      return { error: "not an array" };
    },
  };
  const r = await readVerifiedAnnouncementLogs({
    verified: bad,
    filter: F,
    fromBlock: 1000,
    toBlock: 1010,
  });
  assert.equal(r.verifiedOnlyRange, null);
  assert.equal(r.failures.length, 1);
  assert.match(r.failures[0]!.error, /returned no list/);
  assert.equal(r.telemetry.outcomes.invalid_response, 1);
});

test("verifiedChunk is capped at MAX_GETLOGS_BLOCKS (9,999 inclusive)", async () => {
  const vc: [number, number][] = [];
  await readVerifiedAnnouncementLogs({
    verified: client({ calls: vc }),
    filter: F,
    fromBlock: 0,
    toBlock: 15000,
    verifiedChunk: 50000,
  });
  assert.deepEqual(vc, [[0, 9998], [9999, 15000]]);
});
