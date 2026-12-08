/**
 * ERC-8441 conformance adapter that drives the HYBRID default path of @ephmoney/stealth-receive: `scan` goes through
 * `scanHybridLogs` with a real Announcement log (scheme 3 topic), the code a wallet runs. keygen, send and
 * stealthKey use the byte-level API, which hybrid mode does not change.
 */
import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import { ANNOUNCEMENT_TOPIC, computeStealthKey, createScanner, generateKeys, generateStealthAddress, scanHybridLogs } from '../../src/pq/index.js';

type Hex = `0x${string}`;
const word = (hex: string): string => `0x${hex.replace(/^0x/, '').toLowerCase().padStart(64, '0')}`;

function logOf(a: { stealthAddress: string; ephemeralPubKey: string; metadata: string }) {
  return {
    topics: [ANNOUNCEMENT_TOPIC, word('3'), word(a.stealthAddress), word('0xcafe')],
    data: toHex(encodeArguments([abiBytes(fromHex(a.ephemeralPubKey)), abiBytes(fromHex(a.metadata))])),
    blockNumber: '0x1',
    transactionHash: word('1'),
    logIndex: '0x0',
  };
}

export const adapter = {
  name: '@ephmoney/stealth-receive hybrid default (scanHybridLogs, scheme 3 path)',
  keygen(seed: Hex) {
    const k = generateKeys(fromHex(seed));

    return { metaAddress: toHex(k.metaAddress) as Hex, trackingKey: toHex(k.trackingKey) as Hex, spendingKey: toHex(k.masterKey) as Hex };
  },
  send(metaAddress: Hex, { esk, m }: { esk: Hex; m: Hex }) {
    const g = generateStealthAddress(fromHex(metaAddress), { ephemeralSecretKey: fromHex(esk), encapsulationRandomness: fromHex(m) });

    return { stealthAddress: g.stealthAddress as Hex, ephemeralPubKey: toHex(g.ephemeralPubKey) as Hex, viewTag: g.viewTag };
  },
  scan(keys: { trackingKey: Hex; spendingPublicKey: Hex }, a: { stealthAddress: Hex; ephemeralPubKey: Hex; metadata: Hex }): boolean {
    const s = createScanner(fromHex(keys.trackingKey), fromHex(keys.spendingPublicKey));

    return scanHybridLogs([logOf(a)], { pq: s }).some((p) => p.stealthAddress.toLowerCase() === a.stealthAddress.toLowerCase());
  },
  stealthKey(keys: { trackingKey: Hex; spendingKey: Hex }, a: { stealthAddress: Hex; ephemeralPubKey: Hex }): Hex {
    return toHex(computeStealthKey(a.stealthAddress, fromHex(a.ephemeralPubKey), fromHex(keys.trackingKey), fromHex(keys.spendingKey))) as Hex;
  },
};

export default adapter;
