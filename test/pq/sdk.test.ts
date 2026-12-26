import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import { describe, expect, it } from 'vitest';

import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import { addressOfPoint, requireCompressedPoint } from '../../src/pq/curve.js';
import {
  ANNOUNCEMENT_TOPIC,
  CommitmentMismatchError,
  StealthError,
  commitmentOfBytes,
  createPqScanner,
  decodeMetaAddress,
  deriveKeys,
  encodeCommitHash,
  encodeCommitKeys,
  generatePqKeys,
  masterKeyFromSignature,
  pqAnnouncementLogFilter,
  preparePqPayment,
  scanPqLogs,
  verifyCommittedMetaAddress,
} from '../../src/pq/index.js';

const META = readFileSync(new URL('../fixtures/meta_scheme3.hex', import.meta.url), 'utf8').trim();
const COMMITMENT = '0xc8fc86e6a0eb27f8fc2ea53c029adfd9fa507674ad985768fd5157b427a84934';
const SIG = `0x${'11'.repeat(32)}${'22'.repeat(32)}1b`;
const MASTER = `0x${'07'.repeat(32)}`;

function word(hex: string): string {
  return '0x' + hex.replace(/^0x/, '').padStart(64, '0');
}

/** A raw `Announcement` log as an RPC would return it. */
function announcementLog(p: { stealthAddress: string; ephemeralPubKey: string; metadata: string; schemeId?: number }, extra = {}) {
  return {
    topics: [ANNOUNCEMENT_TOPIC, word((p.schemeId ?? 3).toString(16)), word(p.stealthAddress), word('0xcafe')],
    data: toHex(encodeArguments([abiBytes(fromHex(p.ephemeralPubKey)), abiBytes(fromHex(p.metadata))])),
    ...extra,
  };
}

function addressOfPrivateKey(sk: string): string {
  return addressOfPoint(requireCompressedPoint(secp256k1.getPublicKey(fromHex(sk), true), 'key'));
}

describe('scheme 3 keys', () => {
  it('derives deterministically from a master, same as deriveKeys', () => {
    const a = generatePqKeys({ master: MASTER });
    const b = deriveKeys(fromHex(MASTER));

    expect(a.metaAddress).toBe(toHex(b.metaAddress));
    expect(a.trackingKey).toBe(toHex(b.trackingKey));
    expect(a.masterKey).toBe(toHex(b.masterKey));
    expect(a.metaAddress.length).toBe(2 + 3268);
    expect(a.metaUri).toBe(`st:eth:${a.metaAddress}`);
    expect(a.commitment).toBe(commitmentOfBytes(a.metaAddress));
    expect(generatePqKeys({ master: MASTER, index: 1 }).metaAddress).not.toBe(a.metaAddress);
    expect(a.seed).toBeUndefined();
  });

  it('derives from a signature, ignores v, rejects other lengths', () => {
    const viaSig = generatePqKeys({ signature: SIG });
    const otherV = generatePqKeys({ signature: SIG.slice(0, -2) + '00' });

    expect(viaSig.metaAddress).toBe(otherV.metaAddress);
    expect(masterKeyFromSignature(SIG)).toHaveLength(32);
    expect(viaSig.metaAddress).not.toBe(generatePqKeys({ master: MASTER }).metaAddress);
    expect(() => masterKeyFromSignature('0x1234')).toThrow(StealthError);
    expect(() => generatePqKeys({ master: MASTER, signature: SIG })).toThrow(StealthError);
  });

  it('draws fresh keys when no seed is given', () => {
    const a = generatePqKeys();
    const b = generatePqKeys();

    expect(a.metaAddress).not.toBe(b.metaAddress);
    expect(a.seed).toHaveLength(2 + 256);
    expect(() => decodeMetaAddress(fromHex(a.metaAddress))).not.toThrow();
  });
});

describe('send and scan', () => {
  const keys = generatePqKeys({ signature: SIG });

  it('a payment is found by the receiver and spendable by the one-time key', () => {
    const pay = preparePqPayment({ metaAddress: keys.metaUri, amountWei: 10n ** 16n });

    expect(pay.announceTx.to).toBe('0x55649E01B5Df198D18D95b5cc5051630cfD45564');
    expect(pay.sendTx.to).toBe(pay.stealthAddress);
    expect(fromHex(pay.ephemeralPubKey)).toHaveLength(1601);

    const log = announcementLog(pay, { blockNumber: '0x10', transactionHash: '0xaa', logIndex: '0x2' });
    const hits = scanPqLogs([log, log], { trackingKey: keys.trackingKey, metaAddress: keys.metaAddress, masterKey: keys.masterKey });

    expect(hits).toHaveLength(1);
    expect(hits[0]!.stealthAddress).toBe(pay.stealthAddress);
    expect(hits[0]!.amountWei).toBe(10n ** 16n);
    expect(hits[0]!.blockNumber).toBe(16);
    expect(addressOfPrivateKey(hits[0]!.stealthPrivateKey!)).toBe(pay.stealthAddress);
  });

  it('omits the private key without masterKey and rejects a wrong masterKey', () => {
    const pay = preparePqPayment({ metaAddress: keys.metaAddress, amountWei: 1n });
    const log = announcementLog(pay);
    const hits = scanPqLogs([log], { trackingKey: keys.trackingKey, metaAddress: keys.metaAddress });

    expect(hits).toHaveLength(1);
    expect(hits[0]!.stealthPrivateKey).toBeUndefined();

    const other = generatePqKeys({ master: MASTER });

    expect(() => scanPqLogs([log], { trackingKey: keys.trackingKey, metaAddress: keys.metaAddress, masterKey: other.masterKey })).toThrow(StealthError);
    expect(() => createPqScanner({ trackingKey: other.trackingKey, metaAddress: keys.metaAddress })).toThrow(StealthError);
  });

  it('skips other recipients, wrong scheme, tampered ct and bad address', () => {
    const pay = preparePqPayment({ metaAddress: keys.metaAddress, amountWei: 1n });
    const scanner = createPqScanner(keys);
    const stranger = generatePqKeys({ master: MASTER });
    const tampered = toHex(Uint8Array.from(fromHex(pay.ephemeralPubKey), (b, i) => (i === 500 ? b ^ 1 : b)));

    expect(scanPqLogs([announcementLog(pay)], { ...stranger })).toHaveLength(0);
    expect(scanPqLogs([announcementLog({ ...pay, schemeId: 1 })], Object.assign(scanner, {}))).toHaveLength(0);
    expect(scanPqLogs([announcementLog({ ...pay, ephemeralPubKey: tampered })], Object.assign(scanner, {}))).toHaveLength(0);
    expect(scanPqLogs([announcementLog({ ...pay, stealthAddress: '0x' + '11'.repeat(20) })], Object.assign(scanner, {}))).toHaveLength(0);
    expect(scanPqLogs([{ topics: [], data: '0x' }, { topics: ['0x01'], data: 'zz' }], Object.assign(scanner, {}))).toHaveLength(0);
  });

  it('rejects an invalid meta-address and a non-positive amount', () => {
    expect(() => preparePqPayment({ metaAddress: '0x' + '02'.repeat(66), amountWei: 1n })).toThrow(StealthError);
    expect(() => preparePqPayment({ metaAddress: keys.metaAddress, amountWei: 0n })).toThrow(StealthError);
  });

  it('the log filter is scoped to schemeId 3', () => {
    const f = pqAnnouncementLogFilter({ fromBlock: 255 });

    expect(f.topics).toEqual([ANNOUNCEMENT_TOPIC, word('3')]);
    expect(f.fromBlock).toBe('0xff');
    expect(f.toBlock).toBe('latest');
  });
});

describe('commitments with the Section 2.2 checks', () => {
  it('accepts a scheme 3 ML-KEM-1024 meta-address under its commitment', () => {
    const keys = generatePqKeys({ master: MASTER });
    expect(commitmentOfBytes(keys.metaAddress)).toBe(keys.commitment);
    expect(verifyCommittedMetaAddress(keys.metaAddress, keys.commitment).encapsulationKey).toHaveLength(1568);
    expect(verifyCommittedMetaAddress(fromHex(keys.metaAddress), fromHex(keys.commitment)).spendingPublicKey).toHaveLength(33);
  });

  it('rejects bytes that do not hash to the commitment', () => {
    const flipped = META.slice(0, 100) + (META[100] === '0' ? '1' : '0') + META.slice(101);

    expect(() => verifyCommittedMetaAddress(flipped, COMMITMENT)).toThrow(CommitmentMismatchError);
  });

  it('rejects bytes that match their hash but fail Section 2.2', () => {
    const badLength = '0x' + '02'.repeat(100);
    const badPoint = '0x' + '05'.repeat(1634);
    // 66 bytes of public keys plus a 1568-byte invalid ML-KEM-1024 encapsulation key: 1634 bytes,
    // so the input passes the length guard and is rejected by the encapsulation key check itself.
    const valid = generatePqKeys({ master: MASTER }).metaAddress;
    const badEk = valid.slice(0, 2 + 132) + 'ff'.repeat(1568);

    expect((badEk.length - 2) / 2).toBe(1634);

    for (const bad of [badLength, badPoint]) {
      expect(() => verifyCommittedMetaAddress(bad, commitmentOfBytes(bad))).toThrow(StealthError);
    }

    expect(() => verifyCommittedMetaAddress(badEk, commitmentOfBytes(badEk))).toThrow(/encapsulation key check/);

    // The historical 1250-byte ML-KEM-768 scheme 3 fixture matches its commitment but is no longer a
    // valid scheme 3 meta-address under the ML-KEM-1024 default.
    expect(commitmentOfBytes(META)).toBe(COMMITMENT);
    expect(() => verifyCommittedMetaAddress(META, COMMITMENT)).toThrow(/1634 bytes/);
  });

  it('the commitKeys and commitHash calldata carry the same commitment', () => {
    const keysCall = encodeCommitKeys(META);
    const hashCall = encodeCommitHash(COMMITMENT);

    expect(keysCall.startsWith('0x6d4b01d5')).toBe(true);
    expect(hashCall).toBe('0x1321587a' + word('3').slice(2) + COMMITMENT.slice(2));
    expect(keccak_256(fromHex(META))).toEqual(fromHex(COMMITMENT));
  });
});
