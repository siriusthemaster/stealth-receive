/**
 * Regression tests (26 Dec 2026): odd-length hex, BigInt strings without 0x, failure propagation in
 * batched reads (account facts, decoy balances), lock taking effect before the next call, and
 * per-chain storage in the wallet kit. Offline, recorded anvil answers only.
 */
import { encodeAnnounce } from '../../src/announce.js';
import { COMMITTED_TOPIC, parseCommittedLog } from '../../src/commitments.js';
import { ANNOUNCEMENT_TOPIC } from '../../src/constants.js';
import { parseAnnouncementLog } from '../../src/scan.js';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { decodeBytesAt, encodeBytesTail, parseHex } from '../../src/hex.js';
import { safeLogNumber } from '../../src/lognum.js';
import { readPqAccountFacts } from '../../src/pq/account-facts.js';
import { fromHex } from '../../src/pq/bytes.js';
import { generateKeys } from '../../src/pq/keys.js';
import { createScanner, normalizeSchemeId, scanAnnouncement } from '../../src/pq/scanner.js';
import { generateStealthAddress } from '../../src/pq/sender.js';
import { createStealthWalletKit, memoryStorage } from '../../src/pq/index.js';
import { readBalancesWithDecoys } from '../../src/verifiedread.js';

const keys = generateKeys(Uint8Array.from({ length: 128 }, (_, i) => i));
const scanner = createScanner(keys.trackingKey, keys.metaAddress.slice(0, 33));
const payment = generateStealthAddress(keys.metaAddress, {
  ephemeralSecretKey: new Uint8Array(32).fill(4),
  encapsulationRandomness: new Uint8Array(32).fill(5),
});
const announcement = {
  schemeId: 3,
  stealthAddress: payment.stealthAddress,
  ephemeralPubKey: payment.ephemeralPubKey,
  metadata: Uint8Array.of(payment.viewTag),
} as Parameters<typeof scanAnnouncement>[1];

describe('odd-length hex is rejected, never padded or truncated', () => {
  it.each(['0x0', '0xabc', 'abc', 'f', '0x' + 'ab'.repeat(32) + 'c'])('parseHex(%j) and fromHex(%j) throw', (bad) => {
    expect(() => parseHex(bad)).toThrow(/invalid hex/);
    expect(() => fromHex(bad)).toThrow(/even number of hex digits/);
  });

  it('the even-length twin still decodes', () => {
    expect(parseHex('0x0abc')).toEqual(Uint8Array.of(0x0a, 0xbc));
    expect(fromHex('0x0abc')).toEqual(Uint8Array.of(0x0a, 0xbc));
  });

  it('an announcement whose ephemeral key lost a nibble is a miss, not a match', () => {
    expect(scanAnnouncement(scanner, announcement)).not.toBeNull();
    const epk = String((announcement as { ephemeralPubKey: unknown }).ephemeralPubKey);
    expect(scanAnnouncement(scanner, { ...(announcement as object), ephemeralPubKey: epk.slice(0, -1) } as typeof announcement)).toBeNull();
  });
});

describe('BigInt strings without 0x', () => {
  it.each(['3', '0x3', 'ff', ''])('normalizeSchemeId(%j) is null, so a string schemeId never matches', (s) => {
    expect(normalizeSchemeId(s)).toBeNull();
    expect(scanAnnouncement(scanner, { ...(announcement as object), schemeId: s } as typeof announcement)).toBeNull();
  });

  it('safeLogNumber reads 0x-prefixed hex as hex, decimal digits as decimal, and bare hex letters as null', () => {
    expect(safeLogNumber('0x10')).toBe(16);
    expect(safeLogNumber('10')).toBe(10);
    expect(safeLogNumber('ff')).toBeNull();
    expect(safeLogNumber('0xff')).toBe(255);
    expect(safeLogNumber('0x')).toBeNull();
    expect(safeLogNumber('1.5')).toBeNull();
  });
});

type Entry = { method: string; params: unknown[]; result: unknown };
const V = JSON.parse(readFileSync(join(__dirname, 'vectors', 'account-facts-anvil.json'), 'utf8')) as {
  accounts: Record<string, string>;
  log: Entry[];
};

/** Recorded provider; `failSelector` makes one eth_call fail, like one leg of a multicall reverting. */
function replay(failSelector?: string, oddCode = false) {
  return {
    async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
      const hit = V.log.find((e) => e.method === method && JSON.stringify(e.params).toLowerCase() === JSON.stringify(params).toLowerCase());
      if (!hit) throw new Error(`no recorded answer for ${method} ${JSON.stringify(params)}`);
      if (method === 'eth_call' && failSelector && String((params[0] as { data: string }).data).toLowerCase().startsWith(failSelector)) {
        throw new Error('execution reverted');
      }
      if (method === 'eth_getCode' && oddCode && typeof hit.result === 'string') return hit.result + 'a';
      if (hit.result && typeof hit.result === 'object' && 'error' in (hit.result as object)) throw new Error(String((hit.result as { error: unknown }).error));
      return hit.result;
    },
  };
}

describe('a failed leg of the batched account-facts reads is never reported as stated facts', () => {
  it('baseline: the recorded pqOnly account is post-quantum-only with facts', async () => {
    const r = await readPqAccountFacts(replay(), V.accounts.pqOnly!);
    expect(r.label).toBe('post-quantum-only');
    expect(r.facts).not.toBeNull();
  });

  it.each([
    ['pqScheme', '0x77a63be1'],
    ['pqKeyCommitment', '0x928e4ecc'],
    ['pqKeyIndex', '0x8fa2cb94'],
    ['classicalAuthorities', '0xe0e48eac'],
    ['classicalCosigners', '0xc071fd56'],
    ['upgradeAuthorities', '0xa2dd0fff'],
  ])('%s failing drops the facts and never yields post-quantum-only', async (_name, selector) => {
    const r = await readPqAccountFacts(replay(selector), V.accounts.pqOnly!);
    expect(r.facts).toBeNull();
    expect(r.label).not.toBe('post-quantum-only');
    expect(r.spendingPostQuantum).toBe(false);
  });

  it('odd-length eth_getCode is an error, not silently decoded', async () => {
    await expect(readPqAccountFacts(replay(undefined, true), V.accounts.pqOnly!)).rejects.toThrow();
  });
});

describe('a failed balance read is reported per address, not swallowed', () => {
  const A = '0x' + '11'.repeat(20);
  const B = '0x' + '22'.repeat(20);
  it('the failing address has a null balance and an error entry; the other is read', async () => {
    const client = {
      async request({ method, params = [] }: { method: string; params?: unknown[] }) {
        if (method !== 'eth_getBalance') throw new Error('unexpected ' + method);
        if (String(params[0]).toLowerCase() === B) throw new Error('rate limited');
        return '0x2a';
      },
    };
    const r = await readBalancesWithDecoys({ client, addresses: [A, B], decoysPerAddress: 0 } as Parameters<typeof readBalancesWithDecoys>[0]);
    expect(r.balances[A]).toBe(42n);
    expect(r.balances[B]).toBeNull();
    expect(r.errors[B]).toContain('rate limited');
    expect(r.errors[A]).toBeUndefined();
  });
});

describe('lock takes effect before the next call', () => {
  const SIG = '0x' + 'ab'.repeat(64) + '1b';
  const provider = { async request() { throw new Error('offline'); } };

  it('after lock() returns, the kit is locked and sync rejects as locked', async () => {
    const kit = createStealthWalletKit({ provider, storage: memoryStorage(), account: '0x' + '11'.repeat(20), startBlock: 0 });
    expect(kit.locked).toBe(true);
    kit.unlock(SIG);
    expect(kit.locked).toBe(false);
    const ret = kit.lock();
    expect(ret).toBeUndefined();
    expect(kit.locked).toBe(true);
    await expect(kit.sync()).rejects.toThrow(/locked/);
  });
});

describe('hex decoding edge cases', () => {
  const parsers: [string, (value: string) => Uint8Array][] = [
    ['parseHex', parseHex],
    ['pq fromHex', fromHex],
  ];

  describe.each(parsers)('%s', (_name, parse) => {
    it.each(['0x', ''])('decodes empty input %j as zero bytes', (value) => {
      expect(Array.from(parse(value))).toEqual([]);
    });

    it.each(['0xabc', 'abc'])('rejects odd-length hex %j instead of dropping a nibble', (value) => {
      expect(() => parse(value)).toThrow(/invalid hex|even number of hex digits/);
    });

    it.each(['0xABCDEF', '0xAbCdEF', 'ABCDEF', 'AbCdEF'])('decodes uppercase and mixed-case hex %j', (value) => {
      expect(Array.from(parse(value))).toEqual([0xab, 0xcd, 0xef]);
    });

    it.each(['0x12zz', '12zz', '0x12 34', '12 34', '0x1234\n'])('rejects non-hex characters in %j', (value) => {
      expect(() => parse(value)).toThrow(/invalid hex|even number of hex digits/);
    });
  });
});

describe('ABI hex helpers validate every character and require whole bytes', () => {
  const word = (n: number) => n.toString(16).padStart(64, '0');
  const tail = (body: string, length: number) => word(length) + body.padEnd(64, '0');
  const logData = (body: string, length: number) => '0x' + word(64) + word(128) + tail(body, length) + tail(body, length);
  const log = (data: string) => ({
    topics: [ANNOUNCEMENT_TOPIC, '0x' + word(1), '0x' + word(1), '0x' + word(1)],
    data,
    blockNumber: '0x1',
    transactionHash: '0x' + word(2),
  });
  const committed = (data: string) => ({
    topics: [COMMITTED_TOPIC, '0x' + word(1), '0x' + word(3), '0x' + word(4)],
    data,
    blockNumber: '0x1',
    transactionHash: '0x' + word(2),
  });
  const announce = (metadata: string) =>
    encodeAnnounce({ stealthAddress: '0x' + '11'.repeat(20), ephemeralPublicKey: '0x02' + '11'.repeat(32), metadata });

  it('encodes and decodes empty, uppercase and mixed-case hex', () => {
    expect(encodeBytesTail('0x')).toBe(word(0));
    expect(announce('0x').endsWith(word(0))).toBe(true);
    expect(encodeBytesTail('0xAbCdEF')).toBe(tail('AbCdEF', 3));
    expect(decodeBytesAt('0x' + word(0), 0)).toBe('0x');
    expect(decodeBytesAt('0x' + tail('AbCdEF', 3), 0)).toBe('0xAbCdEF');
    expect(parseAnnouncementLog(log(logData('AbCdEF', 3)))?.metadata).toBe('0xAbCdEF');
    expect(parseCommittedLog(committed('0x' + word(32) + tail('AbCdEF', 3)))?.stealthMetaAddress).toBe('0xabcdef');
  });

  it.each(['0xabc', 'abc', '0x12zz', '12zz', '0x12 34', '12 34'])('rejects malformed ABI input %j', (bad) => {
    expect(() => encodeBytesTail(bad)).toThrow(/invalid hex/);
    expect(() => announce(bad)).toThrow(/invalid hex/);
    expect(() => decodeBytesAt(bad, 0)).toThrow(/invalid hex/);
    expect(parseAnnouncementLog(log(bad))).toBeNull();
    expect(parseCommittedLog(committed(bad))).toBeNull();
  });

  it.each(['a', 'zz', '  '])('rejects an announcement or commitment log with trailing %j', (suffix) => {
    expect(parseAnnouncementLog(log(logData('AbCdEF', 3) + suffix))).toBeNull();
    expect(parseCommittedLog(committed('0x' + word(32) + tail('AbCdEF', 3) + suffix))).toBeNull();
  });

  it('rejects non-hex characters inside an ABI payload', () => {
    expect(parseAnnouncementLog(log(logData('12zz', 2)))).toBeNull();
    expect(parseCommittedLog(committed('0x' + word(32) + tail('12zz', 2)))).toBeNull();
  });
});
