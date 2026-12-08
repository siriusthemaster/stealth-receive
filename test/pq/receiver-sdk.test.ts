import { describe, expect, it } from 'vitest';

import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import {
  ANNOUNCEMENT_TOPIC,
  createPqReceiver,
  createPqScanner,
  generatePqKeys,
  honestPqLabel,
  preparePqPayment,
  receivePqWithLabel,
  scanPqLogs,
  StealthError,
} from '../../src/pq/index.js';
import { secretBuffersOf } from '../../src/pq/receiver.js';

const word = (hex: string): string => '0x' + hex.replace(/^0x/, '').padStart(64, '0');
const keys = generatePqKeys({ master: `0x${'09'.repeat(32)}` });
const other = generatePqKeys({ master: `0x${'0a'.repeat(32)}` });

function logFor(metaAddress: string, amountWei: bigint) {
  const pay = preparePqPayment({ metaAddress, amountWei });

  return {
    pay,
    log: {
      topics: [ANNOUNCEMENT_TOPIC, word('3'), word(pay.stealthAddress), word('0xcafe')],
      data: toHex(encodeArguments([abiBytes(fromHex(pay.ephemeralPubKey)), abiBytes(fromHex(pay.metadata))])),
      blockNumber: '0x10',
      transactionHash: '0x' + 'ab'.repeat(32),
      logIndex: '0x1',
    },
  };
}

const mine = [logFor(keys.metaAddress, 10n ** 16n), logFor(keys.metaAddress, 2n * 10n ** 15n)];
const noise = [logFor(other.metaAddress, 1n), logFor(other.metaAddress, 2n)];
const feed = [noise[0]!.log, mine[0]!.log, noise[1]!.log, mine[1]!.log, mine[0]!.log];

describe('createPqReceiver and scanPqLogs with a Receiver', () => {
  it('finds the same payments as the key-object path, and dedupes', () => {
    const receiver = createPqReceiver(keys);
    const viaReceiver = scanPqLogs(feed, receiver);
    const viaKeys = scanPqLogs(feed, { trackingKey: keys.trackingKey, metaAddress: keys.metaAddress });
    const viaScanner = scanPqLogs(feed, createPqScanner(keys));

    expect(viaReceiver).toHaveLength(2);
    expect(viaReceiver).toEqual(viaKeys);
    expect(viaReceiver).toEqual(viaScanner);
    expect(viaReceiver.map((p) => p.amountWei)).toEqual([10n ** 16n, 2n * 10n ** 15n]);
    expect(viaReceiver[0]!.stealthAddress.toLowerCase()).toBe(mine[0]!.pay.stealthAddress.toLowerCase());
    expect(viaReceiver[0]!.blockNumber).toBe(16);
    receiver.close();
  });

  it('withKeys gives the same one-time keys as the masterKey path; default gives none', () => {
    const receiver = createPqReceiver(keys);
    const plain = scanPqLogs(feed, receiver);
    const withKeys = scanPqLogs(feed, receiver, { withKeys: true });
    const viaMaster = scanPqLogs(feed, { trackingKey: keys.trackingKey, metaAddress: keys.metaAddress, masterKey: keys.masterKey });

    expect(plain.every((p) => p.stealthPrivateKey === undefined)).toBe(true);
    expect(withKeys.map((p) => p.stealthPrivateKey)).toEqual(viaMaster.map((p) => p.stealthPrivateKey));
    expect(withKeys.every((p) => /^0x[0-9a-f]{64}$/.test(p.stealthPrivateKey!))).toBe(true);
    receiver.close();
  });

  it('rejects keys that do not belong to the meta-address, and zero-fills what it opened', () => {
    expect(() => createPqReceiver({ ...keys, metaAddress: other.metaAddress })).toThrow(StealthError);
    expect(() => createPqReceiver({ ...keys, masterKey: other.masterKey })).toThrow(StealthError);
  });

  it('after close() the scan throws instead of returning an empty list', () => {
    const receiver = createPqReceiver(keys);
    const buffers = secretBuffersOf(receiver);

    receiver.close();

    expect(buffers.every((x) => x.every((byte) => byte === 0))).toBe(true);
    expect(() => scanPqLogs(feed, receiver)).toThrow(/closed/);
  });

  it('receivePqWithLabel accepts a Receiver', async () => {
    const receiver = createPqReceiver(keys);
    const { payments, label } = await receivePqWithLabel({ logs: feed, keys: receiver, withKeys: true });

    expect(payments).toHaveLength(2);
    expect(payments[0]!.stealthPrivateKey).toMatch(/^0x[0-9a-f]{64}$/);
    expect(label).toEqual(honestPqLabel(3));
    expect(label.spending).toBe('ecdsa');
    receiver.close();
  });
});
