import test from "node:test";
import assert from "node:assert/strict";
import {
  ANNOUNCER,
  ANNOUNCEMENT_TOPIC,
  REGISTRY,
  SCHEME_ID,
  WORKED_EXAMPLE,
  announcementLogFilter,
  buildEthMetadata,
  deriveStealthAddress,
  encodeAnnounce,
  encodeMetaAddress,
  encodeMetaOf,
  encodeRegisterKeys,
  generateStealthKeys,
  metaUri,
  normalizeMeta,
  parseAnnouncementLog,
  parseMetaAddress,
  preparePayment,
  scanAnnouncement,
  scanAnnouncements,
  stealthAddressFromSpendAndShared,
  viewTagFromSharedHash,
} from "../src/index.ts";
import { parseHex } from "../src/hex.ts";

const WORKED_META = encodeMetaAddress(WORKED_EXAMPLE.P_spend, WORKED_EXAMPLE.P_view);

test("worked example: stealth address and view tag", () => {
  const addr = stealthAddressFromSpendAndShared(WORKED_EXAMPLE.P_spend, WORKED_EXAMPLE.s_h);
  assert.equal(addr, WORKED_EXAMPLE.stealth);
  assert.equal(viewTagFromSharedHash(parseHex(WORKED_EXAMPLE.s_h)), 0xc1);
});

test("parse / encode / URI of a scheme-1 meta-address", () => {
  const parsed = parseMetaAddress(WORKED_META);
  assert.equal(parsed.PSpend.toLowerCase(), WORKED_EXAMPLE.P_spend.toLowerCase());
  assert.equal(parsed.PView.toLowerCase(), WORKED_EXAMPLE.P_view.toLowerCase());
  assert.equal(normalizeMeta("st:eth:" + WORKED_META), WORKED_META.toLowerCase());
  assert.equal(metaUri(WORKED_META), "st:eth:" + WORKED_META.toLowerCase());
  assert.throws(() => parseMetaAddress("0x1234"));
  assert.throws(() => parseMetaAddress("st:eth:0x04" + "aa".repeat(65)));
});

test("generate, derive, and scan is a round trip", () => {
  const keys = generateStealthKeys();
  assert.match(keys.metaAddress, /^0x[0-9a-f]{132}$/);
  const derived = deriveStealthAddress(keys.metaAddress);
  const scanned = scanAnnouncement({
    pView: keys.pView,
    ephemeralPublicKey: derived.ephemeralPublicKey,
    expectedTag: derived.viewTag,
    pSpend: keys.pSpend,
    PSpend: keys.PSpend,
  });
  assert.equal(scanned.match, true);
  if (!scanned.match) return;
  assert.equal(scanned.stealthAddress, derived.stealthAddress);
  assert.equal(scanned.spendAddress, derived.stealthAddress);
  assert.equal(scanned.viewTag, derived.viewTag);
  assert.ok(scanned.spendPrivateKey && scanned.spendPrivateKey.length === 66);
});

test("wrong view tag is a cheap miss; another recipient cannot open the payment", () => {
  const a = generateStealthKeys();
  const b = generateStealthKeys();
  const derived = deriveStealthAddress(a.metaAddress);
  const missTag = scanAnnouncement({
    pView: a.pView,
    ephemeralPublicKey: derived.ephemeralPublicKey,
    // any tag except the real one (a fixed "0x00" failed 1 run in 256, when the real tag was 0x00)
    expectedTag: derived.viewTag === "0x00" ? "0x01" : "0x00",
  });
  assert.deepEqual(missTag, { match: false, reason: "view tag mismatch" });
  const other = scanAnnouncement({
    pView: b.pView,
    ephemeralPublicKey: derived.ephemeralPublicKey,
    expectedTag: derived.viewTag,
    pSpend: b.pSpend,
    PSpend: b.PSpend,
  });
  if (other.match && other.stealthAddress) {
    assert.notEqual(other.stealthAddress.toLowerCase(), derived.stealthAddress.toLowerCase());
  }
});

test("preparePayment builds announce + send txs for the canonical announcer", () => {
  const keys = generateStealthKeys();
  const amount = 5n * 10n ** 16n;
  const pay = preparePayment({ metaAddress: metaUri(keys.metaAddress), amountWei: amount });
  assert.equal(pay.announceTx.to, ANNOUNCER);
  assert.equal(pay.announceTx.value, "0x0");
  assert.ok(pay.announceTx.data.startsWith("0x"));
  assert.equal(pay.sendTx.to, pay.stealthAddress);
  assert.equal(BigInt(pay.sendTx.value), amount);
  const metadata = buildEthMetadata(pay.viewTag, amount);
  assert.equal(pay.metadata, metadata);
  const encoded = encodeAnnounce({
    stealthAddress: pay.stealthAddress,
    ephemeralPublicKey: pay.ephemeralPublicKey,
    metadata,
  });
  assert.equal(pay.announceTx.data, encoded);
});

test("scanAnnouncements recovers the payment from a synthetic announcer log", () => {
  const keys = generateStealthKeys();
  const amount = 10n ** 16n;
  const pay = preparePayment({ metaAddress: keys.metaAddress, amountWei: amount });
  const metadata = pay.metadata;
  // Build a log whose data matches announce(uint256,address,bytes,bytes) event layout:
  // topics: sig, schemeId, stealthAddress, caller; data: two dynamic bytes.
  const pad = (hex: string, n = 64) => hex.replace(/^0x/i, "").padStart(n, "0");
  const tail = (hex: string) => {
    const b = hex.replace(/^0x/i, "");
    const len = (b.length / 2).toString(16).padStart(64, "0");
    return len + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
  };
  const eph = tail(pay.ephemeralPublicKey);
  const md = tail(metadata);
  const data = "0x" + pad((64).toString(16)) + pad((64 + eph.length / 2).toString(16)) + eph + md;
  const log = {
    topics: [
      ANNOUNCEMENT_TOPIC,
      "0x" + pad(SCHEME_ID.toString(16)),
      "0x" + pad(pay.stealthAddress.replace(/^0x/i, "")),
      "0x" + pad("1111111111111111111111111111111111111111"),
    ],
    data,
    blockNumber: "0x1234",
    transactionHash: "0x" + "ab".repeat(32),
    logIndex: "0x0",
  };
  const parsed = parseAnnouncementLog(log);
  assert.ok(parsed);
  assert.equal(parsed!.stealthAddress, pay.stealthAddress);
  assert.equal(parsed!.ephemeralPublicKey.toLowerCase(), pay.ephemeralPublicKey.toLowerCase());
  assert.equal(parsed!.viewTag, pay.viewTag);
  assert.equal(parsed!.token, "ETH");
  assert.equal(parsed!.amount, amount.toString());
  const hits = scanAnnouncements([log], keys);
  assert.equal(hits.length, 1);
  assert.equal(hits[0]!.stealthAddress, pay.stealthAddress);
  assert.equal(hits[0]!.stealthPrivateKey, (scanAnnouncement({
    pView: keys.pView,
    ephemeralPublicKey: pay.ephemeralPublicKey,
    pSpend: keys.pSpend,
    PSpend: keys.PSpend,
  }) as { spendPrivateKey: string }).spendPrivateKey);
});

test("scanAnnouncements returns a replayed Announcement once", () => {
  const keys = generateStealthKeys();
  const esk = new Uint8Array(32).fill(7);
  const pay = preparePayment({ metaAddress: keys.metaAddress, amountWei: 10n ** 17n, ephemeralPriv: esk });
  const pad = (hex: string, n = 64) => hex.replace(/^0x/i, "").padStart(n, "0");
  const tail = (hex: string) => {
    const b = hex.replace(/^0x/i, "");
    const len = (b.length / 2).toString(16).padStart(64, "0");
    return len + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
  };
  const eph = tail(pay.ephemeralPublicKey);
  const md = tail(pay.metadata);
  const data = "0x" + pad((64).toString(16)) + pad((64 + eph.length / 2).toString(16)) + eph + md;
  const log = (tx: string, block: string) => ({
    topics: [
      ANNOUNCEMENT_TOPIC,
      "0x" + pad(SCHEME_ID.toString(16)),
      "0x" + pad(pay.stealthAddress.replace(/^0x/i, "")),
      "0x" + pad("1111111111111111111111111111111111111111"),
    ],
    data,
    blockNumber: block,
    transactionHash: tx,
    logIndex: "0x0",
  });
  const original = log("0x" + "aa".repeat(32), "0x100");
  const replay = log("0x" + "bb".repeat(32), "0x101");
  const hits = scanAnnouncements([original, replay], keys);
  assert.equal(hits.length, 1);
  assert.equal(hits[0]!.txHash, original.transactionHash, "keeps the first (original) announcement");
  assert.equal(scanAnnouncements([original, original], keys).length, 1, "same log twice (overlapping pages)");
  // Parsed announcements (not raw logs) are deduplicated the same way.
  const parsed = [parseAnnouncementLog(original)!, parseAnnouncementLog(replay)!];
  assert.equal(scanAnnouncements(parsed, keys).length, 1);
});

test("ERC-6538 registry calldata and log filter are well-formed", () => {
  const keys = generateStealthKeys();
  const reg = encodeRegisterKeys(keys.metaAddress);
  assert.ok(reg.startsWith("0x"));
  assert.ok(reg.toLowerCase().includes(keys.metaAddress.slice(2)));
  const metaOf = encodeMetaOf("0x1111111111111111111111111111111111111111");
  assert.ok(metaOf.startsWith("0x"));
  const filter = announcementLogFilter({ fromBlock: 19_000_000, toBlock: "latest" });
  assert.equal(filter.address, ANNOUNCER);
  assert.deepEqual(filter.topics, [ANNOUNCEMENT_TOPIC]);
  assert.equal(filter.fromBlock, "0x121eac0");
  assert.equal(REGISTRY.startsWith("0x6538"), true);
});

test("determinism: the same ephemeral private key produces the same stealth address", () => {
  const keys = generateStealthKeys();
  const eph = "0x" + "11".repeat(32);
  const a = deriveStealthAddress(keys.metaAddress, eph);
  const b = deriveStealthAddress(keys.metaAddress, eph);
  assert.equal(a.stealthAddress, b.stealthAddress);
  assert.equal(a.ephemeralPublicKey, b.ephemeralPublicKey);
  assert.equal(a.viewTag, b.viewTag);
});
