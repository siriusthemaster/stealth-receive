import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';

import * as vendored from '../../src/pq/index.js';

/**
 * Cross-check of the vendored scheme 3 code (src/pq) against a built erc8441-ts checkout, the
 * upstream it was vendored from. Set ERC8441_TS_DIR to an erc8441-ts checkout with `npm run build`
 * done (or check it out next to this repo). Without dist/ the suite is skipped, so offline CI is
 * unchanged. Every comparison is byte for byte, in both directions where a direction exists.
 */
const dir = resolve(process.env.ERC8441_TS_DIR ?? '../erc8441-ts');
// Named in the skip message: the default is resolved from the working directory, so the result depends on where the tests run.
const where = `${dir} (${process.env.ERC8441_TS_DIR ? 'ERC8441_TS_DIR' : 'default ../erc8441-ts from the working directory'})`;
const dist = resolve(dir, 'dist/index.js');
const have = existsSync(dist);
const CASES = 24;

const seedOf = (i: number) => Uint8Array.from({ length: 128 }, (_, j) => (j * (2 * i + 3) + i * 17 + 1) & 0xff);
const fill = (n: number, v: number) => new Uint8Array(n).fill(v);
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

describe.skipIf(!have)(`vendored src/pq against erc8441-ts dist (${CASES} cases)`, () => {
  const load = async () => (await import(pathToFileURL(dist).href)) as typeof vendored;

  it('keygen, send, scan both ways, one-time key and deriveKeys agree byte for byte', async () => {
    const up = await load();

    for (let i = 0; i < CASES; i++) {
      const seed = seedOf(i);
      const a = vendored.generateKeys(seed);
      const b = up.generateKeys(seed);

      expect(hex(a.metaAddress), `meta ${i}`).toBe(hex(b.metaAddress));
      expect(hex(a.trackingKey), `tracking ${i}`).toBe(hex(b.trackingKey));
      expect(hex(a.masterKey), `master ${i}`).toBe(hex(b.masterKey));

      const randomness = { ephemeralSecretKey: fill(32, i + 1), encapsulationRandomness: fill(32, i + 101) };
      const pa = vendored.generateStealthAddress(a.metaAddress, randomness);
      const pb = up.generateStealthAddress(b.metaAddress, randomness);

      expect(pa.stealthAddress, `address ${i}`).toBe(pb.stealthAddress);
      expect(hex(pa.ephemeralPubKey), `epk ${i}`).toBe(hex(pb.ephemeralPubKey));
      expect(pa.viewTag, `tag ${i}`).toBe(pb.viewTag);

      const spk = a.metaAddress.slice(0, 33);
      const ann = { stealthAddress: pb.stealthAddress, ephemeralPubKey: pb.ephemeralPubKey, metadata: Uint8Array.of(pb.viewTag) };

      expect(vendored.scanAnnouncement(vendored.createScanner(a.trackingKey, spk), ann)?.stealthAddress, `vendored scans upstream ${i}`).toBe(pb.stealthAddress);
      expect(up.scanAnnouncement(up.createScanner(b.trackingKey, spk), { ...ann, ephemeralPubKey: pa.ephemeralPubKey })?.stealthAddress, `upstream scans vendored ${i}`).toBe(pa.stealthAddress);
      expect(hex(vendored.computeStealthKey(pa.stealthAddress, pa.ephemeralPubKey, a.trackingKey, a.masterKey)), `key ${i}`).toBe(
        hex(up.computeStealthKey(pb.stealthAddress, pb.ephemeralPubKey, b.trackingKey, b.masterKey)),
      );
      expect(hex(vendored.deriveKeys(fill(32, i + 7), i).metaAddress), `deriveKeys ${i}`).toBe(hex(up.deriveKeys(fill(32, i + 7), i).metaAddress));
    }
  });

  it('calldata and log decoding agree', async () => {
    const up = await load();
    const k = vendored.generateKeys(seedOf(1));
    const p = vendored.generateStealthAddress(k.metaAddress, { ephemeralSecretKey: fill(32, 9), encapsulationRandomness: fill(32, 10) });

    expect(vendored.encodeRegisterKeys(k.metaAddress)).toBe(up.encodeRegisterKeys(k.metaAddress));
    const call = { schemeId: 3, stealthAddress: p.stealthAddress, ephemeralPubKey: p.ephemeralPubKey, metadata: Uint8Array.of(p.viewTag) };

    expect(vendored.encodeAnnounce(call)).toBe(up.encodeAnnounce(call));

    for (const bad of [{ ...call, metadata: new Uint8Array(0) }, { ...call, ephemeralPubKey: p.ephemeralPubKey.slice(0, 1120) }, { ...call, schemeId: -1 }]) {
      const code = (f: () => unknown) => { try { f(); return 'ok'; } catch (e) { return (e as { code?: string }).code; } };

      expect(code(() => vendored.encodeAnnounce(bad))).toBe(code(() => up.encodeAnnounce(bad)));
    }
    expect(vendored.encodeStealthMetaAddressOf('0x00000000000000000000000000000000000000aB')).toBe(up.encodeStealthMetaAddressOf('0x00000000000000000000000000000000000000aB'));
    expect(vendored.ANNOUNCEMENT_TOPIC).toBe(up.ANNOUNCEMENT_TOPIC);
  });
});

// Registered only when the checkout is missing, so a run with it reports no skipped placeholder (A-278).
if (!have) describe('vendored src/pq against erc8441-ts dist', () => {
  it(`is skipped: no built erc8441-ts (dist/index.js) at ${where}; set ERC8441_TS_DIR and run npm run build there`, () => {
    expect(have).toBe(false);
  });
});
