import { describe, expect, it } from 'vitest';

import { encodeArguments, bytes as abiBytes } from '../../src/pq/abi.js';
import { toHex } from '../../src/pq/bytes.js';
import { ANNOUNCER } from '../../src/pq/constants.js';
import { ANNOUNCEMENT_TOPIC, decodeAnnouncementLog } from '../../src/pq/contracts.js';

// Parity with erc8441-ts main (PR 18): any contract can emit an event with the Announcement topic, so the decoder
// returns the log's emitter and can drop logs that do not come from the Announcer.
const word = (hex: string) => `0x${hex.replace(/^0x/, '').padStart(64, '0')}`;
const base = {
  topics: [ANNOUNCEMENT_TOPIC, word('3'), word('1111111111111111111111111111111111111111'), word('cafe')],
  data: toHex(encodeArguments([abiBytes(new Uint8Array([2, ...new Array(32).fill(7)])), abiBytes(new Uint8Array([0xaa]))])),
};
const other = '0x00000000000000000000000000000000000000aa';

describe('decodeAnnouncementLog: emitter and the announcer filter', () => {
  it('returns the emitting contract as emitter, checksummed, when the log has an address', () => {
    expect(decodeAnnouncementLog({ ...base, address: ANNOUNCER.toLowerCase() })?.emitter).toBe(ANNOUNCER);
    expect(decodeAnnouncementLog({ ...base, address: other })?.emitter).toBe('0x00000000000000000000000000000000000000AA');
  });

  it('leaves emitter out when the log has no address, and decodes as before', () => {
    const decoded = decodeAnnouncementLog(base);

    expect(decoded).not.toBeNull();
    expect(decoded).not.toHaveProperty('emitter');
    expect(decoded!.schemeId).toBe(3n);
  });

  it('with { announcer }, keeps the Announcer log and drops a log from another contract or without an address', () => {
    expect(decodeAnnouncementLog({ ...base, address: ANNOUNCER }, { announcer: ANNOUNCER })).not.toBeNull();
    expect(decodeAnnouncementLog({ ...base, address: ANNOUNCER.toLowerCase() }, { announcer: ANNOUNCER })).not.toBeNull();
    expect(decodeAnnouncementLog({ ...base, address: other }, { announcer: ANNOUNCER })).toBeNull();
    expect(decodeAnnouncementLog(base, { announcer: ANNOUNCER })).toBeNull();
  });
});
