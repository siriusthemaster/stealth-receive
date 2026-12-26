import { describe, expect, it } from 'vitest';

import { toHex } from '../../src/pq/bytes.js';
import { generateKeys } from '../../src/pq/keys.js';
import { computeStealthKey } from '../../src/pq/methods.js';
import { createReceiver, secretBuffersOf } from '../../src/pq/receiver.js';
import { createScanner, scanAnnouncements } from '../../src/pq/scanner.js';
import { generateStealthAddress } from '../../src/pq/sender.js';
import { publicKeyOf } from '../../src/pq/curve.js';
import { StealthError } from '../../src/pq/errors.js';
import { SCHEME_3, type HybridSuite } from '../../src/pq/suite.js';
import { acvp, b, section2 } from './vectors.js';

const rows = section2.vectors;
const SEED_HEX = rows['V3-01'].given.seeds['128'];
const SEED = b(SEED_HEX);
const keys = generateKeys(SEED);
const esk = b(rows['V3-04'].given.esk);
const m = b(acvp.encapsulation[0]!.m);

function announcement(testing: boolean) {
  const g = generateStealthAddress(keys.metaAddress, testing ? { ephemeralSecretKey: esk, encapsulationRandomness: m } : undefined);

  return { stealthAddress: g.stealthAddress, ephemeralPubKey: g.ephemeralPubKey, metadata: Uint8Array.of(g.viewTag) };
}

// One vector payment (V3-04 esk, ACVP m), a few random payments to us and noise for someone else.
const other = generateKeys(b(rows['V3-01'].given.seeds['128']).map((x, i) => (i === 0 ? x ^ 1 : x)));
const mine = [announcement(true), announcement(false), announcement(false)];
const noise = Array.from({ length: 5 }, () => {
  const g = generateStealthAddress(other.metaAddress);

  return { stealthAddress: g.stealthAddress, ephemeralPubKey: g.ephemeralPubKey, metadata: Uint8Array.of(g.viewTag) };
});
const feed = [noise[0]!, mine[0]!, noise[1]!, mine[1]!, noise[2]!, noise[3]!, mine[2]!, noise[4]!, mine[0]!];

describe('createReceiver: key-holding handle with close()', () => {
  it('seed and hex keys give the same meta-address, matches and stealth keys as the per-call API', () => {
    const fromSeed = createReceiver({ seed: SEED });
    const fromHexKeys = createReceiver({ spendingKey: toHex(keys.masterKey), trackingKey: toHex(keys.trackingKey) });
    const fromSeedHex = createReceiver({ seed: `0x${SEED_HEX}` });

    expect(fromSeed.publicMetaAddress).toEqual(keys.metaAddress);
    expect(fromHexKeys.publicMetaAddressHex).toBe(toHex(keys.metaAddress));
    expect(fromSeedHex.publicMetaAddressHex).toBe(toHex(keys.metaAddress));

    const reference = scanAnnouncements(createScanner(keys.trackingKey, publicKeyOf(keys.masterKey)), feed);
    const a = fromSeed.scan(feed);
    const c = fromHexKeys.scan(feed);

    expect(reference).toHaveLength(3);
    expect(a.map((x) => x.stealthAddress)).toEqual(reference.map((x) => x.stealthAddress));
    expect(c.map((x) => toHex(x.sharedSecret))).toEqual(reference.map((x) => toHex(x.sharedSecret)));

    a.forEach((match, i) => {
      const expected = computeStealthKey(match.stealthAddress, feed.find((f) => f.stealthAddress === match.stealthAddress)!.ephemeralPubKey, keys.trackingKey, keys.masterKey);

      expect(fromSeed.deriveStealthKey(match)).toEqual(expected);
      expect(fromHexKeys.deriveStealthKey(c[i]!)).toEqual(expected);
    });

    // V3-04 vector payment: the first match is the deterministic one.
    expect(a[0]!.stealthAddress.toLowerCase()).toBe(mine[0]!.stealthAddress.toLowerCase());
    expect(fromSeed.scanOne(noise[0]!)).toBeNull();
  });

  it('does not take ownership of caller buffers', () => {
    const seed = SEED.slice();
    const r = createReceiver({ seed });

    r.close();
    expect(seed).toEqual(SEED);
  });

  it('close() zero-fills every secret buffer and later calls throw', () => {
    const r = createReceiver({ seed: SEED });
    const match = r.scan(feed)[0]!;
    const buffers = secretBuffersOf(r);

    expect(buffers).toHaveLength(3);
    expect(buffers.every((x) => x.some((byte) => byte !== 0))).toBe(true);

    r.close();
    r.close();

    expect(r.closed).toBe(true);
    expect(buffers.every((x) => x.every((byte) => byte === 0))).toBe(true);
    expect(() => r.scan(feed)).toThrow(StealthError);
    expect(() => r.scanOne(feed[0]!)).toThrow(/closed/);
    expect(() => r.deriveStealthKey(match)).toThrow(/closed/);
    // Public data stays readable.
    expect(r.publicMetaAddress).toEqual(keys.metaAddress);
  });

  it('rejects bad keys up front', () => {
    expect(() => createReceiver({ seed: SEED.slice(1) })).toThrow(StealthError);
    expect(() => createReceiver({ spendingKey: new Uint8Array(32), trackingKey: keys.trackingKey })).toThrow(StealthError);
    expect(() => createReceiver({ spendingKey: keys.masterKey, trackingKey: keys.trackingKey.slice(1) })).toThrow(StealthError);
  });

  it('expands the keys once, when it is opened: a scan does no key generation and no extra decapsulation', () => {
    const calls = { keygen: 0, decapsulate: 0 };
    const counting: HybridSuite = {
      ...SCHEME_3,
      kem: {
        ...SCHEME_3.kem,
        keygen: (seed) => (calls.keygen++, SCHEME_3.kem.keygen(seed)),
        decapsulate: (ct, dk) => (calls.decapsulate++, SCHEME_3.kem.decapsulate(ct, dk)),
      },
    };
    const count = (f: () => void) => {
      calls.keygen = calls.decapsulate = 0;
      f();

      return { ...calls };
    };
    const spendingPk = publicKeyOf(keys.masterKey);
    const r = createReceiver({ seed: SEED }, counting);

    // Per-call: what an app does without the handle (rebuild the scanner from the tracking key, then scan).
    expect(count(() => scanAnnouncements(createScanner(keys.trackingKey, spendingPk, counting), feed))).toEqual({ keygen: 1, decapsulate: feed.length });
    for (let i = 0; i < 2; i++) expect(count(() => r.scan(feed))).toEqual({ keygen: 0, decapsulate: feed.length });
    expect(count(() => feed.forEach((x) => r.scanOne(x)))).toEqual({ keygen: 0, decapsulate: feed.length });
    r.close();
  });
});
