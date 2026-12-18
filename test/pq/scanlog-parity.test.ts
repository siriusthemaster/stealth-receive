import { describe, expect, it } from 'vitest';

import { generateKeys } from '../../src/pq/keys.js';
import { createScanner } from '../../src/pq/scanner.js';
import { createScannerSet, scanLog } from '../../src/pq/selection.js';
import { generateStealthAddress } from '../../src/pq/sender.js';

/**
 * scanLog keeps every distinct (metadata, caller) pair for a matched address and flags conflicting
 * metadata, and its metadata is a copy even for a Node Buffer (A-119). Same as erc8441-ts main
 * 256f052 (its PRs 18 and 31): metadata is unauthenticated, anyone can replay an announcement with
 * other metadata.
 */
const keys = generateKeys(Uint8Array.from({ length: 128 }, (_, i) => i));
const payment = generateStealthAddress(keys.metaAddress, { ephemeralSecretKey: new Uint8Array(32).fill(4), encapsulationRandomness: new Uint8Array(32).fill(5) });
const set = createScannerSet([createScanner(keys.trackingKey, keys.metaAddress.slice(0, 33))]);
const tag = payment.viewTag;
const at = (metadata: Uint8Array, caller?: string) => ({ schemeId: 3, stealthAddress: payment.stealthAddress, ephemeralPubKey: payment.ephemeralPubKey, metadata, caller });
const A = `0x${'11'.repeat(20)}`;
const B = `0x${'22'.repeat(20)}`;

describe('scanLog: repeats of one address', () => {
  it('one match, first metadata kept, every distinct (metadata, caller) pair listed, conflict flagged', () => {
    const found = scanLog(set, [at(Uint8Array.of(tag, 9), A), at(Uint8Array.of(tag, 9), A), at(Uint8Array.of(tag, 1), B), at(Uint8Array.of(tag, 9), B)]);

    expect(found).toHaveLength(1);
    expect([...found[0]!.metadata]).toEqual([tag, 9]);
    expect(found[0]!.announcements.map((o) => [[...o.metadata], o.caller])).toEqual([
      [[tag, 9], '0x1111111111111111111111111111111111111111'],
      [[tag, 1], '0x2222222222222222222222222222222222222222'],
      [[tag, 9], '0x2222222222222222222222222222222222222222'],
    ]);
    expect(found[0]!.metadataConflict).toBe(true);
  });

  it('the same metadata from two callers is not a conflict', () => {
    const found = scanLog(set, [at(Uint8Array.of(tag, 9), A), at(Uint8Array.of(tag, 9), B)]);

    expect(found[0]!.announcements).toHaveLength(2);
    expect(found[0]!.metadataConflict).toBe(false);
  });

  it('metadata given as a Node Buffer is copied, not shared', () => {
    const buffer = Buffer.from([tag, 1, 2, 3]);
    const found = scanLog(set, [at(buffer)]);

    buffer[1] = 0x77;
    expect(found[0]!.metadata[1]).toBe(1);
    expect(found[0]!.announcements[0]!.metadata[1]).toBe(1);
    expect(found[0]!.announcements[0]!.caller).toBeUndefined();
  });
});
