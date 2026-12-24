import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { secp256k1 } from "@noble/curves/secp256k1";
import {
  ANNOUNCEMENT_TOPIC,
  MalformedEphemeralKeyError,
  MalformedMetaAddressError,
  SCHEME_ID,
  deriveStealthAddress,
  encodeMetaAddress,
  parseAnnouncementLog,
  preparePayment,
  scanAnnouncement,
  scanAnnouncements,
  toHex,
  type ParsedAnnouncement,
  type RpcLog,
} from "../src/index.ts";

// Issue #7: malformed ephemeral public keys in the scan and withdraw paths.
// Vectors: test/fixtures/negative-ephemeral-keys.json.

type Vector = {
  name: string;
  category: string;
  ephemeralPublicKey: string;
  kind: "malformed" | "view-tag-mismatch" | "valid" | "valid-uncompressed";
  expectedTag?: string;
};

const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/negative-ephemeral-keys.json", import.meta.url), "utf8"),
) as {
  fieldPrime: string;
  keys: { ephemeralPublicKey: string; ephemeralPublicKeyUncompressed: string; viewTag: string };
  cases: Vector[];
};

// Throwaway test scalars, the same ones the fixture notes name.
const pView = "0x" + "11".repeat(32);
const pSpend = "0x" + "22".repeat(32);
const esk = new Uint8Array(32).fill(7);
const PView = toHex(secp256k1.getPublicKey(pView.slice(2), true));
const PSpend = toHex(secp256k1.getPublicKey(pSpend.slice(2), true));
const keys = { pView, pSpend, PSpend };

const MISSING = "malformed ephemeral key";
const MISS = { match: false, reason: MISSING };
const malformed = fixture.cases.filter((c) => c.kind === "malformed");
const byKind = (kind: Vector["kind"]) => fixture.cases.filter((c) => c.kind === kind);

const payment = preparePayment({
  metaAddress: encodeMetaAddress(PSpend, PView),
  amountWei: 10n ** 16n,
  ephemeralPriv: esk,
});

/** An Announcement log in the announce(...) event layout, carrying exactly these ephemeral key bytes. */
function announcementLog(ephemeralPublicKey: string, logIndex: number): RpcLog {
  const pad = (hex: string) => hex.replace(/^0x/i, "").padStart(64, "0");
  const tail = (hex: string) => {
    const b = hex.replace(/^0x/i, "");
    return Math.floor(b.length / 2).toString(16).padStart(64, "0") + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
  };
  const eph = tail(ephemeralPublicKey);
  const md = tail(payment.metadata);
  return {
    topics: [
      ANNOUNCEMENT_TOPIC,
      "0x" + pad(SCHEME_ID.toString(16)),
      "0x" + pad(payment.stealthAddress),
      "0x" + pad("cafe"),
    ],
    data: "0x" + pad((64).toString(16)) + pad((64 + eph.length / 2).toString(16)) + eph + md,
    blockNumber: "0x1234",
    transactionHash: "0x" + "ab".repeat(32),
    logIndex: "0x" + logIndex.toString(16),
  };
}

const goodLog = announcementLog(payment.ephemeralPublicKey, 9);
const expected = scanAnnouncement({ ...keys, ephemeralPublicKey: payment.ephemeralPublicKey, expectedTag: payment.viewTag });

/** A parsed announcement that names the real stealth address but carries a malformed ephemeral key. */
function parsedWith(ephemeralPublicKey: string): ParsedAnnouncement {
  return { ...(parseAnnouncementLog(goodLog) as ParsedAnnouncement), ephemeralPublicKey };
}

test("fixture: built from secp256k1 and the fixed test key, and covers every category in issue #7", () => {
  assert.equal(BigInt(fixture.fieldPrime), secp256k1.CURVE.Fp.ORDER);
  assert.equal(fixture.keys.ephemeralPublicKey, toHex(secp256k1.getPublicKey(esk, true)));
  assert.equal(fixture.keys.ephemeralPublicKeyUncompressed, toHex(secp256k1.getPublicKey(esk, false)));
  assert.equal(payment.ephemeralPublicKey, fixture.keys.ephemeralPublicKey);
  assert.equal(payment.viewTag, fixture.keys.viewTag);
  assert.equal(expected.match, true);
  for (const category of [
    "empty",
    "truncated",
    "wrong length",
    "wrong prefix",
    "x >= p",
    "y >= p",
    "not on curve",
    "infinity / zero",
  ]) {
    assert.ok(malformed.some((c) => c.category === category), category);
  }
  assert.equal(byKind("view-tag-mismatch").length, 1);
  assert.ok(byKind("valid").length >= 3);
  assert.equal(byKind("valid-uncompressed").length, 1);
});

for (const c of malformed) {
  test(`${c.category}: ${c.name}`, () => {
    const epk = c.ephemeralPublicKey;

    // Scan only (no pSpend): a clean miss, never a throw.
    let scan: unknown;
    assert.doesNotThrow(() => {
      scan = scanAnnouncement({ pView, ephemeralPublicKey: epk });
    });
    assert.deepEqual(scan, MISS);
    assert.deepEqual(scanAnnouncement({ pView, PSpend, ephemeralPublicKey: epk, expectedTag: fixture.keys.viewTag }), MISS);

    // Withdraw path (pSpend given): a typed error, and no key comes back.
    let derived: unknown;
    assert.throws(
      () => {
        derived = scanAnnouncement({ ...keys, ephemeralPublicKey: epk });
      },
      (e: unknown) => {
        assert.ok(e instanceof MalformedEphemeralKeyError);
        assert.ok(e instanceof Error);
        assert.equal(e.name, "MalformedEphemeralKeyError");
        assert.equal(e.reason, MISSING);
        return true;
      },
    );
    assert.equal(derived, undefined);

    // parseAnnouncementLog decodes bytes and does not check the curve: it returns null or the raw key, never throws.
    let parsed: ParsedAnnouncement | null = null;
    assert.doesNotThrow(() => {
      parsed = parseAnnouncementLog(announcementLog(epk, 0));
    });
    if (parsed !== null) assert.equal(typeof (parsed as ParsedAnnouncement).ephemeralPublicKey, "string");

    // Batch scan: the malformed entry is skipped, as a raw log and as an already parsed announcement,
    // and the valid payment next to it is still recovered with the same spend key.
    const want = (expected as { spendPrivateKey: string }).spendPrivateKey;
    for (const batch of [
      [announcementLog(epk, 0), goodLog],
      [parsedWith(epk), goodLog],
    ]) {
      let hits: ReturnType<typeof scanAnnouncements> = [];
      assert.doesNotThrow(() => {
        hits = scanAnnouncements(batch, keys);
      });
      assert.equal(hits.length, 1);
      assert.equal(hits[0]!.ephemeralPublicKey, payment.ephemeralPublicKey);
      assert.equal(hits[0]!.stealthPrivateKey, want);
    }
    assert.deepEqual(scanAnnouncements([announcementLog(epk, 0)], keys), []);
  });
}

test("a valid key with a flipped view tag is a clean miss with no key, with or without pSpend", () => {
  for (const c of byKind("view-tag-mismatch")) {
    assert.notEqual(c.expectedTag, fixture.keys.viewTag);
    const miss = { match: false, reason: "view tag mismatch" };
    assert.deepEqual(scanAnnouncement({ pView, ephemeralPublicKey: c.ephemeralPublicKey, expectedTag: c.expectedTag }), miss);
    assert.deepEqual(
      scanAnnouncement({ ...keys, ephemeralPublicKey: c.ephemeralPublicKey, expectedTag: c.expectedTag }),
      miss,
    );
  }
});

test("valid controls still match, and still derive the spend key when pSpend is given", () => {
  for (const c of [...byKind("valid"), ...byKind("valid-uncompressed")]) {
    const scan = scanAnnouncement({ pView, ephemeralPublicKey: c.ephemeralPublicKey });
    assert.equal(scan.match, true, c.name);
    const full = scanAnnouncement({ ...keys, ephemeralPublicKey: c.ephemeralPublicKey });
    assert.equal(full.match, true, c.name);
    if (!full.match) continue;
    assert.match(full.spendPrivateKey ?? "", /^0x[0-9a-f]{64}$/, c.name);
    assert.equal(full.stealthAddress, full.spendAddress, c.name);
  }
  // The uncompressed form of the same point gives the same result as the compressed form.
  const compressed = scanAnnouncement({ ...keys, ephemeralPublicKey: fixture.keys.ephemeralPublicKey });
  const uncompressed = scanAnnouncement({ ...keys, ephemeralPublicKey: fixture.keys.ephemeralPublicKeyUncompressed });
  assert.deepEqual(uncompressed, compressed);
  assert.deepEqual(compressed, expected);
});

test("a batch of only malformed logs returns no payments, and a mixed batch returns only the real one", () => {
  const bad = malformed.map((c, i) => announcementLog(c.ephemeralPublicKey, i));
  assert.deepEqual(scanAnnouncements(bad, keys), []);
  const mixed = scanAnnouncements([...bad.slice(0, 5), goodLog, ...bad.slice(5)], keys);
  assert.equal(mixed.length, 1);
  assert.equal(mixed[0]!.stealthAddress, payment.stealthAddress);
});

test("a bad view key or spend public key is still the caller's error, not a malformed ephemeral key", () => {
  const epk = fixture.keys.ephemeralPublicKey;
  const notMalformed = (e: unknown) => e instanceof Error && !(e instanceof MalformedEphemeralKeyError);
  assert.throws(() => scanAnnouncement({ pView: "0x1234", ephemeralPublicKey: epk }), notMalformed);
  assert.throws(() => scanAnnouncement({ pView, pSpend, PSpend: "0x05" + "11".repeat(32), ephemeralPublicKey: epk }), notMalformed);
});

// Sender path (derive.ts): the same vectors as one half of a meta-address. A meta-address can come from the
// permissionless ERC-6538 Registry or a pay link, so a bad key there is a typed error, and nothing is derived.
const bare = (hex: string) => hex.replace(/^0x/i, "");
const isMalformedMeta = (e: unknown) => {
  assert.ok(e instanceof MalformedMetaAddressError);
  assert.ok(e instanceof Error);
  assert.equal(e.name, "MalformedMetaAddressError");
  assert.equal(e.reason, "malformed meta-address");
  assert.match(e.message, /^malformed meta-address: /);
  assert.ok((e as { cause?: unknown }).cause instanceof Error);
  return true;
};

test("deriveStealthAddress and preparePayment throw MalformedMetaAddressError for every malformed key, as spend or view key", () => {
  for (const c of malformed) {
    for (const meta of ["0x" + bare(c.ephemeralPublicKey) + bare(PView), "0x" + bare(PSpend) + bare(c.ephemeralPublicKey)]) {
      let derived: unknown;
      assert.throws(() => {
        derived = deriveStealthAddress(meta, esk);
      }, isMalformedMeta, c.name);
      assert.equal(derived, undefined, c.name);
      assert.throws(() => preparePayment({ metaAddress: meta, amountWei: 1n, ephemeralPriv: esk }), isMalformedMeta, c.name);
    }
  }
});

test("valid compressed keys still derive as either half of a meta-address; an uncompressed key is refused", () => {
  for (const c of byKind("valid")) {
    for (const meta of ["0x" + bare(c.ephemeralPublicKey) + bare(PView), "0x" + bare(PSpend) + bare(c.ephemeralPublicKey)]) {
      const d = deriveStealthAddress(meta, esk);
      assert.match(d.stealthAddress, /^0x[0-9a-fA-F]{40}$/, c.name);
    }
  }
  // The real meta-address gives the payment the scan tests above recover.
  assert.equal(deriveStealthAddress(encodeMetaAddress(PSpend, PView), esk).stealthAddress, payment.stealthAddress);
  // Meta-addresses carry compressed keys only, so a valid uncompressed key is still a malformed meta-address.
  for (const c of byKind("valid-uncompressed")) {
    assert.throws(() => deriveStealthAddress("0x" + bare(PSpend) + bare(c.ephemeralPublicKey), esk), isMalformedMeta);
  }
});

test("a bad ephemeral private key is still the caller's error, not a malformed meta-address", () => {
  const meta = encodeMetaAddress(PSpend, PView);
  const notMalformed = (e: unknown) => e instanceof Error && !(e instanceof MalformedMetaAddressError);
  assert.throws(() => deriveStealthAddress(meta, new Uint8Array(32)), notMalformed);
});
