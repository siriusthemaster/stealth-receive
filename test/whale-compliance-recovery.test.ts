import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  buildComplianceBundle,
  computeReceiptsRoot,
  exportComplianceCsv,
  DualFinishTracker,
  type StealthReceipt,
  type StorageLike,
} from "../src/index.js";

const VIEW_PUB = "0x" + "ab".repeat(33);

const SAMPLE_RECEIPTS: StealthReceipt[] = [
  {
    chainId: 1,
    blockNumber: 24_000_120,
    txHash: "0x" + "11".repeat(32),
    stealthAddress: "0x1111111111111111111111111111111111111111",
    ephemeralPubKey: "0x02" + "22".repeat(32),
    assetSymbol: "ETH",
    tokenAddress: "0x0000000000000000000000000000000000000000",
    amountWei: "10000000000000000000",
    timestampIso: "2026-12-26T09:00:00Z",
    destinationVault: "0x9999999999999999999999999999999999999999",
  },
  {
    chainId: 1,
    blockNumber: 24_000_050,
    txHash: "0x" + "aa".repeat(32),
    stealthAddress: "0x2222222222222222222222222222222222222222",
    ephemeralPubKey: "0x03" + "33".repeat(32),
    assetSymbol: "USDC",
    tokenAddress: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    amountWei: "500000000000",
    timestampIso: "2026-12-26T08:00:00Z",
  },
];

describe("whale view-key compliance export", () => {
  it("produces deterministic Merkle root regardless of receipt order", () => {
    const b1 = buildComplianceBundle(VIEW_PUB, SAMPLE_RECEIPTS, "2026-12-26T10:30:00Z");
    const b2 = buildComplianceBundle(VIEW_PUB, [...SAMPLE_RECEIPTS].reverse(), "2026-12-26T10:30:00Z");
    assert.equal(b1.merkleRoot, b2.merkleRoot);
    assert.equal(b1.receiptCount, 2);
    assert.equal(b1.receipts[0]?.blockNumber, 24_000_050);
  });

  it("prevents delimiter collision in receipt leaves", () => {
    const rA: StealthReceipt = { ...SAMPLE_RECEIPTS[0]!, assetSymbol: "A|B", amountWei: "1" };
    const rB: StealthReceipt = { ...SAMPLE_RECEIPTS[0]!, assetSymbol: "A", amountWei: "B|1" };
    assert.notEqual(computeReceiptsRoot([rA]), computeReceiptsRoot([rB]));
  });

  it("rejects malformed view public keys", () => {
    assert.throws(() => buildComplianceBundle("0x1234", SAMPLE_RECEIPTS));
    assert.throws(() => buildComplianceBundle("not-hex", SAMPLE_RECEIPTS));
  });

  it("neutralizes spreadsheet formula injection in CSV export", () => {
    const hostile: StealthReceipt = {
      ...SAMPLE_RECEIPTS[0]!,
      assetSymbol: '=HYPERLINK("https://evil.test")',
    };
    const bundle = buildComplianceBundle(VIEW_PUB, [hostile], "2026-12-26T10:30:00Z");
    const csv = exportComplianceCsv(bundle);
    assert.ok(csv.includes("'=HYPERLINK("));
    assert.ok(csv.includes(bundle.merkleRoot));
  });
});

describe("dual-finish monotonic tracker", () => {
  function memStorage(): StorageLike {
    const m = new Map<string, string>();
    return {
      getItem: (k) => m.get(k) ?? null,
      setItem: (k, v) => {
        m.set(k, v);
      },
    };
  }

  it("enforces monotonic forward stages and persists across reload", () => {
    const store = memStorage();
    const t1 = new DualFinishTracker(store);
    t1.registerSeen("pay-1", "0x1111111111111111111111111111111111111111", "1000");
    t1.advance("pay-1", "SIGNED", "Signed sweep order");
    assert.throws(() => t1.advance("pay-1", "IDLE", "Regress"), /Monotonic status violation/);

    const t2 = new DualFinishTracker(store);
    assert.equal(t2.list()[0]?.stage, "SIGNED");
  });

  it("leaves zero phantom pending rows on relay failure and supports own-wallet fallback", async () => {
    const store = memStorage();
    const tracker = new DualFinishTracker(store);
    tracker.registerSeen("pay-2", "0x2222222222222222222222222222222222222222", "2000");
    tracker.advance("pay-2", "SIGNED", "Signed");

    // Failed relay without fallback must stay at SIGNED (zero phantom SUBMITTED_RELAYER row)
    const afterFail = await tracker.submitViaRelayerOrFallback("pay-2", async () => ({
      ok: false,
      reason: "503",
    }));
    assert.equal(afterFail.stage, "SIGNED");
    assert.equal(afterFail.txHash, undefined);

    // Failed relay with own-wallet fallback advances cleanly to SUBMITTED_OWN_WALLET
    const afterFallback = await tracker.submitViaRelayerOrFallback(
      "pay-2",
      async () => ({ ok: false, reason: "timeout" }),
      async () => ({ txHash: "0x" + "dd".repeat(32) })
    );
    assert.equal(afterFallback.stage, "SUBMITTED_OWN_WALLET");
    assert.equal(afterFallback.txHash, "0x" + "dd".repeat(32));
  });

  it("survives strict privacy browsers where storage throws", () => {
    const throwingStorage: StorageLike = {
      getItem: () => {
        throw new Error("SecurityError");
      },
      setItem: () => {
        throw new Error("QuotaExceededError");
      },
    };
    const tracker = new DualFinishTracker(throwingStorage);
    const rec = tracker.registerSeen("pay-3", "0x3333333333333333333333333333333333333333", "3000");
    assert.equal(rec.stage, "IDLE");
    tracker.advance("pay-3", "CONFIRMED", "Done", "0x" + "ee".repeat(32));
    assert.equal(tracker.list()[0]?.stage, "CONFIRMED");
  });
});

describe("offline IPFS recovery HTML", () => {
  it("contains zero external script/link/img URLs and embeds exact DarkSweepVault selectors", () => {
    const html = readFileSync(resolve(process.cwd(), "recovery/offline-recovery.html"), "utf8");
    assert.ok(!/<script[^>]+src=/i.test(html));
    assert.ok(!/<link[^>]+href=/i.test(html));
    assert.ok(!/<img[^>]+src=/i.test(html));
    assert.ok(html.includes("0x20ff430b")); // rescue(address,address,uint256)
    assert.ok(html.includes("0xe646e14a")); // sweepDirect(address,address,uint256)
    assert.ok(html.includes("ALLOWED_HOSTS"));
    assert.ok(html.includes("Content-Security-Policy"));
  });
});
