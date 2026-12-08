/** The plain byte-level `/pq` API wrapped for the conformance suite (the Kohaku-style adapter). */
import { fromHex, toHex } from '../../src/pq/bytes.js';
import { computeStealthKey, createScanner, generateKeys, generateStealthAddress, scanAnnouncement } from '../../src/pq/index.js';

type Hex = `0x${string}`;

export const adapter = {
  name: '@ephmoney/stealth-receive /pq byte API',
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

    return scanAnnouncement(s, { stealthAddress: a.stealthAddress, ephemeralPubKey: fromHex(a.ephemeralPubKey), metadata: fromHex(a.metadata) }) !== null;
  },
  stealthKey(keys: { trackingKey: Hex; spendingKey: Hex }, a: { stealthAddress: Hex; ephemeralPubKey: Hex }): Hex {
    return toHex(computeStealthKey(a.stealthAddress, fromHex(a.ephemeralPubKey), fromHex(keys.trackingKey), fromHex(keys.spendingKey))) as Hex;
  },
};
