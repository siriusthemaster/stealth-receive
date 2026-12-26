import { describe, expect, it } from 'vitest';

import { address, bytes, encodeCall, selector, uint256 } from '../../src/pq/abi.js';
import { DS_COMBINER } from '../../src/pq/constants.js';
import { ML_KEM_768 } from '../../src/pq/kem.js';
import { generateKeys } from '../../src/pq/keys.js';
import { generateStealthAddress } from '../../src/pq/sender.js';
import { defineSuite, SCHEME_NAME } from '../../src/pq/suite.js';
import { toHex } from '../../src/pq/bytes.js';
import {
  ANNOUNCEMENT_TOPIC,
  decodeAnnouncementLog,
  decodeStealthMetaAddressResult,
  encodeAnnounce,
  encodeRegisterKeys,
  encodeStealthMetaAddressOf,
  erc20TransferMetadata,
  nativeTransferMetadata,
} from '../../src/pq/contracts.js';
import { StealthError } from '../../src/pq/errors.js';
import { generateKeys } from '../../src/pq/keys.js';
import { generateStealthAddress } from '../../src/pq/sender.js';
import { abiOracle, b, rustPayment } from './vectors.js';

describe('calldata matches an independent encoder (viem, see tests/vectors/abi-oracle.json)', () => {
  it('selectors and the Announcement topic', () => {
    expect(toHex(selector('announce(uint256,address,bytes,bytes)'))).toBe(abiOracle.selectors.announce);
    expect(toHex(selector('registerKeys(uint256,bytes)'))).toBe(abiOracle.selectors.registerKeys);
    expect(toHex(selector('stealthMetaAddressOf(address,uint256)'))).toBe(abiOracle.selectors.stealthMetaAddressOf);
    expect(ANNOUNCEMENT_TOPIC).toBe(abiOracle.announcementTopic);
  });

  it('announce(3, address, epk || ct, metadata) matches viem ABI layout and schemeId 3 ML-KEM-1024 validation', () => {
    expect(
      toHex(encodeCall('announce(uint256,address,bytes,bytes)', [
        uint256(3n),
        address(rustPayment.stealth_address),
        bytes(b(rustPayment.ephemeral_pub_key)),
        bytes(b(rustPayment.metadata)),
      ])),
    ).toBe(abiOracle.announceCalldata);
    const keys = generateKeys(Uint8Array.from({ length: 128 }, (_, i) => (i * 7 + 3) & 0xff));
    const gen = generateStealthAddress(keys.metaAddress);
    const call = { stealthAddress: gen.stealthAddress, ephemeralPubKey: gen.ephemeralPubKey, metadata: Uint8Array.of(gen.viewTag) };
    expect(encodeAnnounce(call)).toBe(encodeAnnounce({ ...call, schemeId: 3 }));
  });

  it('registerKeys(3, meta) and the empty clear of a schemeId 1 entry', () => {
    expect(toHex(encodeCall('registerKeys(uint256,bytes)', [uint256(3n), bytes(b(rustPayment.meta_address))]))).toBe(abiOracle.registerKeysCalldata);
    const keys = generateKeys(Uint8Array.from({ length: 128 }, (_, i) => (i * 7 + 3) & 0xff));
    expect(encodeRegisterKeys(keys.metaAddress)).toBe(toHex(encodeCall('registerKeys(uint256,bytes)', [uint256(3n), bytes(keys.metaAddress)])));
    expect(encodeRegisterKeys(new Uint8Array(0), 1)).toBe(abiOracle.clearKeysCalldata);
  });

  it('refuses to register an invalid schemeId 3 meta-address', () => {
    expect(() => encodeRegisterKeys(new Uint8Array(66))).toThrow(/1634 bytes/);
  });

  it('stealthMetaAddressOf(registrant, 3) and its result', () => {
    expect(encodeStealthMetaAddressOf(abiOracle.caller)).toBe(abiOracle.stealthMetaAddressOfCalldata);
    const scheme3Draft768 = defineSuite({ schemeId: 3, name: SCHEME_NAME, kem: ML_KEM_768, combinerDomain: DS_COMBINER });
    expect(toHex(decodeStealthMetaAddressResult(abiOracle.stealthMetaAddressOfResult, scheme3Draft768)!.spendingPublicKey)).toBe(rustPayment.meta_address.slice(0, 68));
    expect(decodeStealthMetaAddressResult(abiOracle.emptyResult)).toBeNull();
  });
});

describe('Announcement logs', () => {
  const log = { topics: abiOracle.logTopics, data: abiOracle.logData };

  it('decodes the log the independent encoder produced', () => {
    const decoded = decodeAnnouncementLog(log)!;

    expect(decoded.schemeId).toBe(3n);
    expect(decoded.stealthAddress).toBe(abiOracle.checksumStealthAddress);
    expect(decoded.caller.toLowerCase()).toBe(abiOracle.caller);
    expect(toHex(decoded.ephemeralPubKey)).toBe(rustPayment.ephemeral_pub_key);
    expect(toHex(decoded.metadata)).toBe(rustPayment.metadata);
  });

  it('is null for other events and for malformed logs, never a throw', () => {
    expect(decodeAnnouncementLog({ topics: ['0x' + '00'.repeat(32)], data: '0x' })).toBeNull();
    expect(decodeAnnouncementLog({ ...log, topics: log.topics.slice(0, 3) })).toBeNull();
    expect(decodeAnnouncementLog({ ...log, data: '0x' })).toBeNull();
    expect(decodeAnnouncementLog({ ...log, data: log.data.slice(0, -64) })).toBeNull();
    expect(decodeAnnouncementLog({ ...log, data: 'zz' })).toBeNull();
    expect(decodeAnnouncementLog({ ...log, topics: [log.topics[0]!, log.topics[1]!, '0x' + 'ff'.repeat(32), log.topics[3]!] })).toBeNull();
  });

  it('is null when a bytes length claims more than the data holds', () => {
    const huge = `0x${'00'.repeat(31)}40${'00'.repeat(31)}80${'ff'.repeat(32)}${'00'.repeat(32)}`;

    expect(decodeAnnouncementLog({ ...log, data: huge })).toBeNull();
  });
});

describe('ERC-5564 token metadata', () => {
  it('native: view tag, 0xeeeeeeee, 0xEeee...EEeE, amount (the V3-08a layout)', () => {
    const metadata = nativeTransferMetadata(0x02, 10n ** 18n);

    expect(toHex(metadata)).toBe(
      '0x02eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee0000000000000000000000000000000000000000000000000de0b6b3a7640000',
    );
    expect(metadata.length).toBe(57);
  });

  it('erc20: view tag, transfer selector, token, amount', () => {
    const metadata = erc20TransferMetadata(0xab, '0xdAC17F958D2ee523a2206206994597C13D831ec7', 1_000_000n);

    expect(metadata.length).toBe(57);
    expect(toHex(metadata.slice(0, 5))).toBe('0xaba9059cbb');
    expect(toHex(metadata.slice(5, 25))).toBe('0xdac17f958d2ee523a2206206994597c13d831ec7');
  });
});

describe('encodeAnnounce refuses calls that scanners would skip (same checks as erc8441-ts main)', () => {
  const keys = generateKeys(Uint8Array.from({ length: 128 }, (_, i) => (i * 7 + 3) & 0xff));
  const p = generateStealthAddress(keys.metaAddress, { ephemeralSecretKey: new Uint8Array(32).fill(2), encapsulationRandomness: new Uint8Array(32).fill(3) });
  const call = { schemeId: 3, stealthAddress: p.stealthAddress, ephemeralPubKey: p.ephemeralPubKey, metadata: Uint8Array.of(p.viewTag) };
  const code = (f: () => unknown) => {
    try {
      f();

      return 'ok';
    } catch (error) {
      return (error as StealthError).code;
    }
  };

  it('a valid scheme 3 call encodes', () => {
    expect(encodeAnnounce(call)).toMatch(/^0x/);
  });

  it('empty metadata, a 1120-byte ephemeralPubKey, a bad epk point and a negative schemeId are refused', () => {
    const badPoint = Uint8Array.from(p.ephemeralPubKey);

    badPoint[0] = 0x05;
    expect(code(() => encodeAnnounce({ ...call, metadata: new Uint8Array(0) }))).toBe('invalid-length');
    expect(code(() => encodeAnnounce({ ...call, ephemeralPubKey: p.ephemeralPubKey.slice(0, 1120) }))).toBe('invalid-length');
    expect(code(() => encodeAnnounce({ ...call, ephemeralPubKey: badPoint }))).toBe('invalid-point');
    expect(code(() => encodeAnnounce({ ...call, schemeId: -1 }))).toBe('invalid-suite');
  });
});
