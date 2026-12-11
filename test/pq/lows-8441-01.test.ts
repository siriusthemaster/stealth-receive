// Bug bounty 8441-01: low-S normalization, scalar range, legacy twin, malformed log integers.
import { secp256k1 } from '@noble/curves/secp256k1';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';
import { describe, expect, it } from 'vitest';

import { fromHex, toHex, utf8ToBytes } from '../../src/pq/bytes.js';
import {
  StealthError,
  createStealthWalletKit,
  generatePqKeys,
  legacyMasterKeyFromSignature,
  masterKeyCandidatesFromSignature,
  masterKeyFromSignature,
  safeLogNumber,
  scanPqLogs,
} from '../../src/pq/index.js';
import { scanHybridLogs } from '../../src/pq/hybrid.js';

const N = secp256k1.CURVE.n;
const hex32 = (x: bigint) => x.toString(16).padStart(64, '0');
const sig = (r: bigint, s: bigint, v = 0x1b) => `0x${hex32(r)}${hex32(s)}${v.toString(16)}`;
const legacyHkdf = (rs: string) =>
  hkdf(sha256, fromHex(`0x${rs}`), utf8ToBytes('ephmoney/stealth-receive/pq-master/v1'), utf8ToBytes('pq-stealth-master'), 32);

const R = 0x1111n * 10n ** 60n;
const S_LOW = 0x2222n * 10n ** 60n;
const S_HIGH = N - S_LOW;

describe('8441-01: masterKeyFromSignature low-S', () => {
  it('both malleable forms of one signature give the same master and keys', () => {
    expect(S_HIGH > N / 2n).toBe(true);
    const a = masterKeyFromSignature(sig(R, S_LOW));
    const b = masterKeyFromSignature(sig(R, S_HIGH, 0x1c));
    expect(toHex(a)).toBe(toHex(b));
    expect(generatePqKeys({ signature: sig(R, S_LOW) }).metaAddress).toBe(generatePqKeys({ signature: sig(R, S_HIGH) }).metaAddress);
  });

  it('a low-S signature derives exactly what 0.5.x derived (no migration for RFC 6979 wallets)', () => {
    expect(toHex(masterKeyFromSignature(sig(R, S_LOW)))).toBe(toHex(legacyHkdf(hex32(R) + hex32(S_LOW))));
    expect(legacyMasterKeyFromSignature(sig(R, S_LOW))).toBeNull();
    expect(masterKeyCandidatesFromSignature(sig(R, S_LOW))).toHaveLength(1);
  });

  it('a high-S signature exposes the legacy twin the old derivation used', () => {
    const legacy = legacyMasterKeyFromSignature(sig(R, S_HIGH));
    expect(legacy).not.toBeNull();
    expect(toHex(legacy!)).toBe(toHex(legacyHkdf(hex32(R) + hex32(S_HIGH))));
    const c = masterKeyCandidatesFromSignature(sig(R, S_HIGH));
    expect(c).toHaveLength(2);
    expect(toHex(c[0]!)).toBe(toHex(masterKeyFromSignature(sig(R, S_LOW))));
  });

  it('rejects r or s outside [1, n - 1]', () => {
    for (const bad of [sig(0n, S_LOW), sig(R, 0n), sig(N, S_LOW), sig(R, N), sig(R, (1n << 256n) - 1n)]) {
      expect(() => masterKeyFromSignature(bad)).toThrow(StealthError);
      expect(() => legacyMasterKeyFromSignature(bad)).toThrow(StealthError);
    }
    expect(() => masterKeyFromSignature(sig(1n, N - 1n))).not.toThrow();
  });

  it('wallet kit opens the legacy keys only when they are what the registry holds', () => {
    const provider = { request: async () => '0x0' };
    const store = new Map<string, string>();
    const storage = { get: async (k: string) => store.get(k) ?? null, set: async (k: string, v: string) => void store.set(k, v), delete: async (k: string) => void store.delete(k) };
    const mk = () => createStealthWalletKit({ provider, storage, account: '0x1111111111111111111111111111111111111111', startBlock: 1 } as never);
    const high = sig(R, S_HIGH);
    const legacyMeta = generatePqKeys({ master: legacyMasterKeyFromSignature(high)! }).metaAddress;
    const newMeta = generatePqKeys({ signature: high }).metaAddress;
    expect(legacyMeta).not.toBe(newMeta);
    expect(mk().unlock(high).metaAddress).toBe(newMeta);
    expect(mk().unlock(high, { registeredMetaAddress: legacyMeta }).metaAddress).toBe(legacyMeta);
    expect(mk().unlock(high, { registeredMetaAddress: '0x1234' }).metaAddress).toBe(newMeta);
  });
});

describe('8441-01: malformed integers never throw out of a scan batch', () => {
  it('safeLogNumber', () => {
    expect(safeLogNumber('0x10')).toBe(16);
    expect(safeLogNumber('42')).toBe(42);
    expect(safeLogNumber(7)).toBe(7);
    expect(safeLogNumber(7n)).toBe(7);
    for (const bad of [1.5, '12.5', 'abc', NaN, -1, '-0x1', '0x', '', {}, 2 ** 60, `0x${'f'.repeat(20)}`]) expect(safeLogNumber(bad)).toBeNull();
    expect(safeLogNumber(undefined)).toBeNull();
  });

  it('scanPqLogs and scanHybridLogs keep going past a log with a non-integer blockNumber', () => {
    const keys = generatePqKeys({ signature: sig(R, S_LOW) });
    const bad = { topics: ['0x00'], data: '0x', blockNumber: 1.5, logIndex: '12.5', transactionHash: '0xaa' };
    expect(() => scanPqLogs([bad as never], { trackingKey: keys.trackingKey, metaAddress: keys.metaAddress })).not.toThrow();
    expect(() => scanHybridLogs([bad as never], { pq: { trackingKey: keys.trackingKey, metaAddress: keys.metaAddress } as never })).not.toThrow();
  });
});
