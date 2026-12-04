import { readFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';

import { bytes, decodeBytesAt, encodeArguments } from '../../src/pq/abi.js';
import { bigIntToBytes, bytesToBigInt, fromHex, toHex } from '../../src/pq/bytes.js';
import {
  ANNOUNCEMENT_TOPIC,
  createScannerSet,
  decodeAnnouncementLog,
  decodeMetaAddress,
  decodeStealthMetaAddressResult,
  defineSuite,
  deriveKeys,
  encodeAnnounce,
  encodeMetaAddress,
  encodeRegisterKeys,
  generateStealthAddress,
  ML_KEM_1024,
  nativeTransferMetadata,
  registerSuite,
  scanLog,
  SCHEME_3,
  selectSuite,
  spendKey,
  bindScanner,
  type HybridSuite,
} from '../../src/pq/index.js';
import { addressOfPoint, publicKeyOf, requireCompressedPoint } from '../../src/pq/curve.js';

/**
 * Suite retirement (Magicians 29923 #17). A recipient moves from schemeId 3 to a successor suite
 * and clears its schemeId 3 entry in ERC-6538. A wallet that cached the old meta-address can still
 * pay under schemeId 3. Clearing the entry cannot stop that payment, so the recipient has to find it.
 */

/** Test-only successor suite: ML-KEM-1024 under an unregistered schemeId. */
const SUCCESSOR: HybridSuite = registerSuite(
  defineSuite({
    schemeId: 0xfff4,
    name: 'experimental successor (direct KEM, hybrid, ML-KEM-1024)',
    kem: ML_KEM_1024,
    combinerDomain: 'pq-stealth/hybrid-payment/v1/ML-KEM-1024/successor-test',
  }),
);
const PREFERENCE: readonly HybridSuite[] = [SUCCESSOR, SCHEME_3];

const RECIPIENT = '0x1111111111111111111111111111111111111111';
const SENDER = '0x2222222222222222222222222222222222222222';

/** In-memory ERC-6538: applies real `registerKeys` calldata, answers `stealthMetaAddressOf` as ABI bytes. */
class FakeRegistry {
  private readonly entries = new Map<string, Uint8Array>();

  apply(registrant: string, calldata: string): void {
    const data = fromHex(calldata).slice(4);
    const schemeId = bytesToBigInt(data.slice(0, 32));

    this.entries.set(`${registrant.toLowerCase()}:${schemeId}`, decodeBytesAt(data, 32));
  }

  stealthMetaAddressOf(registrant: string, schemeId: number): Uint8Array {
    return encodeArguments([bytes(this.entries.get(`${registrant.toLowerCase()}:${schemeId}`) ?? new Uint8Array(0))]);
  }

  /** What a sender reads fresh: every suite it implements, `null` for empty or missing. */
  read(registrant: string, suites: readonly HybridSuite[]): Map<number, Uint8Array | null> {
    return new Map(
      suites.map((suite) => {
        const value = decodeBytesAt(this.stealthMetaAddressOf(registrant, suite.schemeId), 0);

        return [suite.schemeId, value.length === 0 ? null : value];
      }),
    );
  }
}

/** The `Announcement` log the ERC-5564 announcer would emit for an `announce()` call. */
function announcementLog(calldata: string, caller: string): { topics: string[]; data: string } {
  const data = fromHex(calldata).slice(4);
  const word = (bytes20: string) => toHex(bigIntToBytes(BigInt(bytes20), 32));

  return {
    topics: [ANNOUNCEMENT_TOPIC, toHex(data.slice(0, 32)), toHex(data.slice(32, 64)), word(caller)],
    data: toHex(encodeArguments([bytes(decodeBytesAt(data, 64)), bytes(decodeBytesAt(data, 96))])),
  };
}

function pay(metaAddress: Uint8Array, suite: HybridSuite, amountWei: bigint) {
  const payment = generateStealthAddress(metaAddress, undefined, suite);
  const calldata = encodeAnnounce({
    schemeId: suite.schemeId,
    stealthAddress: payment.stealthAddress,
    ephemeralPubKey: payment.ephemeralPubKey,
    metadata: nativeTransferMetadata(payment.viewTag, amountWei),
  });

  return { payment, log: announcementLog(calldata, SENDER) };
}

describe('retired suite: a late payment to a cleared ERC-6538 entry is still found (Magicians 29923 #17)', () => {
  const master = new Uint8Array(32).fill(0x42);
  const old = deriveKeys(master, 0, SCHEME_3);
  const next = deriveKeys(master, 0, SUCCESSOR);
  const registry = new FakeRegistry();

  // Day 0: the recipient registers schemeId 3. A wallet reads it and caches the meta-address.
  registry.apply(RECIPIENT, encodeRegisterKeys(old.metaAddress, SCHEME_3.schemeId));
  const cached = decodeStealthMetaAddressResult(registry.stealthMetaAddressOf(RECIPIENT, 3))!;

  // Day 1: the recipient registers the successor and retires schemeId 3 by clearing its entry.
  registry.apply(RECIPIENT, encodeRegisterKeys(next.metaAddress, SUCCESSOR.schemeId));
  registry.apply(RECIPIENT, encodeRegisterKeys(new Uint8Array(0), SCHEME_3.schemeId));

  it('the registry shows the retirement: schemeId 3 reads as unregistered', () => {
    expect(decodeStealthMetaAddressResult(registry.stealthMetaAddressOf(RECIPIENT, 3))).toBeNull();
    expect(decodeStealthMetaAddressResult(registry.stealthMetaAddressOf(RECIPIENT, SUCCESSOR.schemeId), SUCCESSOR)).not.toBeNull();
  });

  it('a sender that re-reads the registry does not choose the retired suite', () => {
    const choice = selectSuite(registry.read(RECIPIENT, PREFERENCE), PREFERENCE)!;

    expect(choice.suite).toBe(SUCCESSOR);
    expect(choice.metaAddress).toEqual(next.metaAddress);

    // Even a sender that prefers schemeId 3 cannot pick it once the entry is empty.
    expect(selectSuite(registry.read(RECIPIENT, PREFERENCE), [SCHEME_3])).toBeNull();
  });

  it('selectSuite skips empty, missing and malformed entries, and follows the sender preference order', () => {
    const entries = new Map<number, Uint8Array | null>([
      [SUCCESSOR.schemeId, new Uint8Array(66)],
      [3, old.metaAddress],
    ]);

    expect(selectSuite(entries, PREFERENCE)?.suite).toBe(SCHEME_3);
    expect(selectSuite(new Map([[3, null]]), PREFERENCE)).toBeNull();
    expect(selectSuite(new Map(), PREFERENCE)).toBeNull();
  });

  it('a sender on the cached meta-address still pays under the retired suite, and the scanner finds it', () => {
    const late = pay(encodeMetaAddress(cached), SCHEME_3, 10n ** 17n);
    const fresh = pay(next.metaAddress, SUCCESSOR, 2n * 10n ** 17n);
    const noise = pay(deriveKeys(new Uint8Array(32).fill(7)).metaAddress, SCHEME_3, 1n);

    // The recipient keeps the schemeId 3 scanner after retiring: retirement is not "drop history".
    const scanners = createScannerSet([
      bindScanner(next.trackingKey, decodeMetaAddress(next.metaAddress, SUCCESSOR), SUCCESSOR),
      bindScanner(old.trackingKey, decodeMetaAddress(old.metaAddress)),
    ]);
    const logs = [noise.log, late.log, fresh.log].map((log) => decodeAnnouncementLog(log)!);
    const found = scanLog(scanners, logs);

    expect(found.map((f) => f.schemeId)).toEqual([3, SUCCESSOR.schemeId]);

    const [retired, current] = found;

    // Stealth address derived, one-time key controls it, payload (ERC-5564 token metadata) intact.
    expect(retired!.match.stealthAddress).toBe(late.payment.stealthAddress);
    const key = spendKey(old.masterKey, retired!.match);
    expect(addressOfPoint(requireCompressedPoint(publicKeyOf(key), 'stealth'))).toBe(late.payment.stealthAddress);
    expect(retired!.metadata[0]).toBe(late.payment.viewTag);
    expect(bytesToBigInt(retired!.metadata.slice(25, 57))).toBe(10n ** 17n);

    expect(current!.match.stealthAddress).toBe(fresh.payment.stealthAddress);
    expect(spendKey(next.masterKey, current!.match).length).toBe(32);
  });

  it('without the retired-suite scanner the late payment is missed, which is why the set keeps it', () => {
    const late = pay(encodeMetaAddress(cached), SCHEME_3, 10n ** 17n);
    const onlyNew = createScannerSet([bindScanner(next.trackingKey, decodeMetaAddress(next.metaAddress, SUCCESSOR), SUCCESSOR)]);

    expect(scanLog(onlyNew, [decodeAnnouncementLog(late.log)!])).toEqual([]);
  });

  it('a scanner set refuses two scanners for one schemeId and skips unknown schemeIds', () => {
    const s3 = bindScanner(old.trackingKey, decodeMetaAddress(old.metaAddress));

    expect(() => createScannerSet([s3, s3])).toThrow(/schemeId 3/);

    const unknown = { ...decodeAnnouncementLog(pay(old.metaAddress, SCHEME_3, 1n).log)!, schemeId: 99n };
    expect(scanLog(createScannerSet([s3]), [unknown])).toEqual([]);
  });
});

describe('retired-suite vector (tests/vectors/retired-suite.json)', () => {
  it('a deterministic late schemeId 3 payment after the entry is cleared: pinned bytes, found, spendable', () => {
    const v = JSON.parse(readFileSync(new URL('./vectors/retired-suite.json', import.meta.url), 'utf8'));
    const keys = deriveKeys(fromHex(v.given.master), v.given.keygen_index);
    const registry = new FakeRegistry();

    registry.apply(RECIPIENT, encodeRegisterKeys(keys.metaAddress));
    const cached = encodeMetaAddress(decodeStealthMetaAddressResult(registry.stealthMetaAddressOf(RECIPIENT, 3))!);
    registry.apply(RECIPIENT, encodeRegisterKeys(new Uint8Array(0), 3));
    expect(selectSuite(registry.read(RECIPIENT, [SCHEME_3]))).toBeNull();

    const p = generateStealthAddress(cached, { ephemeralSecretKey: fromHex(v.given.esk), encapsulationRandomness: fromHex(v.given.m) });
    const metadata = nativeTransferMetadata(p.viewTag, BigInt(v.given.amount_wei));
    const calldata = encodeAnnounce({ stealthAddress: p.stealthAddress, ephemeralPubKey: p.ephemeralPubKey, metadata });

    expect(toHex(sha256(keys.metaAddress))).toBe(v.expect.meta_address_sha256);
    expect(toHex(keys.trackingKey)).toBe(v.expect.tracking_key);
    expect(p.stealthAddress).toBe(v.expect.stealth_address);
    expect(p.viewTag).toBe(v.expect.view_tag);
    expect(toHex(sha256(p.ephemeralPubKey))).toBe(v.expect.ephemeral_pub_key_sha256);
    expect(toHex(metadata)).toBe(v.expect.metadata);
    expect(toHex(sha256(fromHex(calldata)))).toBe(v.expect.announce_calldata_sha256);

    const set = createScannerSet([bindScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress))]);
    const [found] = scanLog(set, [decodeAnnouncementLog(announcementLog(calldata, SENDER))!]);

    expect(found?.match.stealthAddress).toBe(v.expect.stealth_address);
    expect(toHex(spendKey(keys.masterKey, found!.match))).toBe(v.expect.stealth_sk);
  });
});
