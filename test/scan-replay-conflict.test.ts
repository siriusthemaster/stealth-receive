import test from "node:test";
import assert from "node:assert/strict";
import {
  ANNOUNCEMENT_TOPIC,
  MAX_ANNOUNCEMENTS_PER_ADDRESS,
  SCHEME_ID,
  buildErc20Metadata,
  buildEthMetadata,
  generateStealthKeys,
  payLinkScanRecipient,
  preparePayment,
  scanAnnouncements,
  scanPayLink,
} from "../src/index.ts";

// The Announcer is permissionless: once a payment's announce tx is public, anyone can copy its stealth
// address and ephemeral key and announce them again with metadata the sender never wrote. These tests
// check that scanAnnouncements keeps such a copy visible instead of dropping it without a trace.

const USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const pad = (hex: string, n = 64) => hex.replace(/^0x/i, "").padStart(n, "0");
const tail = (hex: string) => {
  const b = hex.replace(/^0x/i, "");
  const len = (b.length / 2).toString(16).padStart(64, "0");
  return len + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
};

function setup() {
  const keys = generateStealthKeys();
  const pay = preparePayment({ metaAddress: keys.metaAddress, amountWei: 10n ** 17n, ephemeralPriv: new Uint8Array(32).fill(9) });
  const log = (o: { metadata: string; caller: string; tx: string; block: string; index?: string }) => {
    const eph = tail(pay.ephemeralPublicKey);
    const md = tail(o.metadata);
    return {
      topics: [ANNOUNCEMENT_TOPIC, "0x" + pad(SCHEME_ID.toString(16)), "0x" + pad(pay.stealthAddress), "0x" + pad(o.caller)],
      data: "0x" + pad((64).toString(16)) + pad((64 + eph.length / 2).toString(16)) + eph + md,
      blockNumber: o.block,
      transactionHash: o.tx,
      logIndex: o.index ?? "0x0",
    };
  };
  return { keys, pay, log };
}

test("a front-run copy with other metadata is kept and flagged, not dropped", () => {
  const { keys, pay, log } = setup();
  // The sender pays 25 USDC. A copy that claims 1000 ETH lands earlier in the same block.
  const real = log({ metadata: buildErc20Metadata(pay.viewTag, USDC, 25_000_000n), caller: "11".repeat(20), tx: "0x" + "aa".repeat(32), block: "0x200", index: "0x5" });
  const forged = log({ metadata: buildEthMetadata(pay.viewTag, 1000n * 10n ** 18n), caller: "22".repeat(20), tx: "0x" + "bb".repeat(32), block: "0x200", index: "0x1" });

  const hits = scanAnnouncements([forged, real], keys);
  assert.equal(hits.length, 1, "one stealth address, one payment");
  const hit = hits[0]!;
  assert.equal(hit.metadataConflict, true);
  assert.equal(hit.announcements.length, 2);
  // Top-level fields describe the first log in input order, here the forged one, so callers must read the flag.
  assert.equal(hit.txHash, forged.transactionHash);
  assert.deepEqual(hit.announcements.map((a) => a.asset?.kind), ["ETH", "ERC20"]);
  assert.equal(hit.announcements[1]!.asset?.token, USDC);
  assert.equal(hit.announcements[1]!.asset?.amount, "25000000");
  assert.equal(hit.announcements[1]!.txHash, real.transactionHash);

  // Either input order gives the same set and the same flag.
  const reversed = scanAnnouncements([real, forged], keys)[0]!;
  assert.equal(reversed.metadataConflict, true);
  assert.equal(reversed.announcements.length, 2);
});

test("a replay with the same metadata from another caller is listed but is not a conflict", () => {
  const { keys, pay, log } = setup();
  const original = log({ metadata: pay.metadata, caller: "11".repeat(20), tx: "0x" + "aa".repeat(32), block: "0x100" });
  const replay = log({ metadata: pay.metadata, caller: "33".repeat(20), tx: "0x" + "cc".repeat(32), block: "0x101" });
  const hit = scanAnnouncements([original, replay], keys)[0]!;
  assert.equal(hit.metadataConflict, false);
  assert.equal(hit.announcements.length, 2);
  assert.equal(hit.txHash, original.transactionHash);
});

test("the same log twice (overlapping pages) stays one announcement", () => {
  const { keys, pay, log } = setup();
  const original = log({ metadata: pay.metadata, caller: "11".repeat(20), tx: "0x" + "aa".repeat(32), block: "0x100" });
  const hit = scanAnnouncements([original, original], keys)[0]!;
  assert.equal(hit.metadataConflict, false);
  assert.equal(hit.announcements.length, 1);
  assert.equal(hit.announcements[0]!.metadata.toLowerCase(), pay.metadata.toLowerCase());
});

test("a stranger's keys see neither the payment nor the copy", () => {
  const { pay, log } = setup();
  const stranger = generateStealthKeys();
  const real = log({ metadata: pay.metadata, caller: "11".repeat(20), tx: "0x" + "aa".repeat(32), block: "0x100" });
  const forged = log({ metadata: buildEthMetadata(pay.viewTag, 1n), caller: "22".repeat(20), tx: "0x" + "bb".repeat(32), block: "0x100", index: "0x1" });
  assert.equal(scanAnnouncements([real, forged], stranger).length, 0);
});

test("per-address announcement cap bounds memory under spam while still flagging late metadata conflicts", () => {
  const { keys, pay, log } = setup();
  const logs = [];
  for (let i = 0; i < MAX_ANNOUNCEMENTS_PER_ADDRESS + 20; i++) {
    const caller = i.toString(16).padStart(40, "0");
    logs.push(log({ metadata: pay.metadata, caller, tx: "0x" + i.toString(16).padStart(64, "0"), block: "0x100", index: "0x" + i.toString(16) }));
  }
  // A conflicting metadata arrives after the per-address cap is already full.
  logs.push(
    log({
      metadata: buildErc20Metadata(pay.viewTag, USDC, 99_000_000n),
      caller: "ff".repeat(20),
      tx: "0x" + "ff".repeat(32),
      block: "0x101",
      index: "0x0",
    }),
  );

  const hits = scanAnnouncements(logs, keys);
  assert.equal(hits.length, 1);
  assert.equal(hits[0]!.announcements.length, MAX_ANNOUNCEMENTS_PER_ADDRESS);
  assert.equal(hits[0]!.metadataConflict, true, "conflict must still be flagged even after cap is reached");
});

test("scanPayLink deduplicates across pages in O(1) and enforces per-address cap", async () => {
  const { keys, pay, log } = setup();
  const page1 = [];
  for (let i = 0; i < 40; i++) {
    page1.push(log({ metadata: pay.metadata, caller: i.toString(16).padStart(40, "0"), tx: "0x" + i.toString(16).padStart(64, "0"), block: "0x64", index: "0x" + i.toString(16) }));
  }
  const page2 = [
    // Duplicate of first log from page 1
    page1[0]!,
    // Conflicting metadata on page 2
    log({ metadata: buildErc20Metadata(pay.viewTag, USDC, 25_000_000n), caller: "ee".repeat(20), tx: "0x" + "ee".repeat(32), block: "0x65", index: "0x0" }),
  ];
  // Plus enough extra distinct callers to exceed MAX_ANNOUNCEMENTS_PER_ADDRESS
  for (let i = 40; i < MAX_ANNOUNCEMENTS_PER_ADDRESS + 15; i++) {
    page2.push(log({ metadata: pay.metadata, caller: i.toString(16).padStart(40, "0"), tx: "0x" + i.toString(16).padStart(64, "0"), block: "0x65", index: "0x" + i.toString(16) }));
  }

  let getLogsCalls = 0;
  const mockRpc = {
    request: async ({ method }: { method: string }) => {
      if (method === "eth_blockNumber") return "0x65";
      if (method === "eth_getLogs") {
        getLogsCalls += 1;
        return getLogsCalls === 1 ? page1 : page2;
      }
      throw new Error(`unexpected method ${method}`);
    },
  };

  const progressFound: number[] = [];
  const res = await scanPayLink("ethereum", keys, mockRpc, {
    fromBlock: 100,
    toBlock: 101,
    cursor: {
      v: 1,
      chain: "eth",
      recipient: payLinkScanRecipient(keys),
      from: 100,
      lastBlock: null,
      found: [],
      pageSize: 1,
    },
    onProgress: (p) => progressFound.push(p.found),
  });

  assert.equal(getLogsCalls, 2);
  assert.equal(res.state.found.length, MAX_ANNOUNCEMENTS_PER_ADDRESS);
  assert.equal(res.payments.length, 1);
  assert.equal(res.payments[0]!.announcements.length, MAX_ANNOUNCEMENTS_PER_ADDRESS);
  assert.equal(res.payments[0]!.metadataConflict, true);
  assert.deepEqual(progressFound, [1, 1]);
});

// 64 forged copies (same forged metadata, other callers) land before the sender's own announcement.
function forgedFlood() {
  const s = setup();
  const forged = Array.from({ length: MAX_ANNOUNCEMENTS_PER_ADDRESS }, (_, i) =>
    s.log({ metadata: buildEthMetadata(s.pay.viewTag, 1n), caller: i.toString(16).padStart(40, "0"), tx: "0x" + i.toString(16).padStart(64, "0"), block: "0x64", index: "0x" + i.toString(16) }),
  );
  const real = (block: string) =>
    s.log({ metadata: buildErc20Metadata(s.pay.viewTag, USDC, 25_000_000n), caller: "ee".repeat(20), tx: "0x" + "ee".repeat(32), block, index: "0x80" });
  return { ...s, forged, real };
}

test("the first conflicting announcement after the cap is kept, not only flagged", () => {
  const { keys, forged, real } = forgedFlood();
  const hit = scanAnnouncements([...forged, real("0x65")], keys)[0]!;
  assert.equal(hit.metadataConflict, true);
  assert.equal(hit.announcements.length, MAX_ANNOUNCEMENTS_PER_ADDRESS);
  assert.equal(hit.announcements.at(-1)!.asset?.token, USDC);
  assert.equal(hit.txHash, forged[0]!.transactionHash, "top-level fields still describe the first log");
});

for (const [name, realBlock, pageSize] of [["on a later page", 101, 1], ["on the same page", 100, 1], ["in one large page", 101, 100]] as const) {
  test(`scanPayLink flags and keeps a conflict that arrives after the cap, ${name}, also after a resume`, async () => {
    const { keys, forged, real } = forgedFlood();
    const logs = [...forged, real("0x" + realBlock.toString(16))];
    const rpc = {
      request: async ({ method, params }: { method: string; params?: unknown[] }) => {
        if (method !== "eth_getLogs") throw new Error(`unexpected method ${method}`);
        const f = params![0] as { fromBlock: string; toBlock: string };
        return logs.filter((l) => Number(l.blockNumber) >= Number(f.fromBlock) && Number(l.blockNumber) <= Number(f.toBlock));
      },
    };
    const cursor = { v: 1 as const, chain: "eth" as const, recipient: payLinkScanRecipient(keys), from: 100, lastBlock: null, found: [], pageSize };
    const check = (r: Awaited<ReturnType<typeof scanPayLink>>) => {
      assert.equal(r.payments.length, 1);
      assert.equal(r.payments[0]!.metadataConflict, true);
      assert.equal(r.state.found.length, MAX_ANNOUNCEMENTS_PER_ADDRESS);
      assert.equal(r.payments[0]!.announcements.filter((a) => a.asset?.token === USDC && a.asset.amount === "25000000").length, 1);
    };
    const first = await scanPayLink("ethereum", keys, rpc, { toBlock: 101, cursor });
    check(first);
    // The resumed scan reads blocks 100 and 101 again: nothing is added twice or lost.
    check(await scanPayLink("ethereum", keys, rpc, { toBlock: 102, cursor: JSON.parse(JSON.stringify(first.state)) }));
  });
}
