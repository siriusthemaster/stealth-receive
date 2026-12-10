import test from "node:test";
import assert from "node:assert/strict";
import { readBalancesWithDecoys, readVerifiedAnnouncementLogs, type Eip1193Request } from "../src/index.ts";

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
  const r = await readBalancesWithDecoys({ client: c, addresses: [OWN], decoysPerAddress: 3 });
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
