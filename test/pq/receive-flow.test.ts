import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import {
  ANNOUNCEMENT_TOPIC,
  generatePqKeys,
  honestPqLabel,
  PQ_ACCOUNT_INTERFACE_ID,
  PQ_LABEL_TEXT,
  preparePqPayment,
  readPqAccountFacts,
  receivePqWithLabel,
} from '../../src/pq/index.js';

const V = JSON.parse(readFileSync(new URL('./vectors/account-facts-anvil.json', import.meta.url), 'utf8'));
const replay = {
  async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
    const hit = V.log.find((e: { method: string; params: unknown[] }) => e.method === method && JSON.stringify(e.params) === JSON.stringify(params));

    if (!hit) throw new Error(`no recorded answer for ${method}`);
    if (hit.result && typeof hit.result === 'object' && 'error' in hit.result) throw new Error(hit.result.error);

    return hit.result;
  },
};
const word = (hex: string): string => '0x' + hex.replace(/^0x/, '').padStart(64, '0');
const keys = generatePqKeys({ master: `0x${'07'.repeat(32)}` });
const pay = preparePqPayment({ metaAddress: keys.metaAddress, amountWei: 10n ** 16n });
const log = {
  topics: [ANNOUNCEMENT_TOPIC, word('3'), word(pay.stealthAddress), word('0xcafe')],
  data: toHex(encodeArguments([abiBytes(fromHex(pay.ephemeralPubKey)), abiBytes(fromHex(pay.metadata))])),
};
const scanKeys = { trackingKey: keys.trackingKey, metaAddress: keys.metaAddress };

describe('scheme 3 receive with an honest PQ label', () => {
  it('same reader as erc8441-ts', () => expect(PQ_ACCOUNT_INTERFACE_ID).toBe('0xe8c2c2bc'));

  it('no destination: discovery hybrid, spending ECDSA', async () => {
    const { payments, label } = await receivePqWithLabel({ logs: [log], keys: scanKeys });

    expect(payments).toHaveLength(1);
    expect(payments[0]!.stealthAddress.toLowerCase()).toBe(pay.stealthAddress.toLowerCase());
    expect(label.discovery).toBe('post-quantum-hybrid');
    expect(label.spending).toBe('ecdsa');
    expect(label.lines).toEqual([PQ_LABEL_TEXT.discoveryHybrid, PQ_LABEL_TEXT.spendingEcdsa]);
  });

  it('sweep into our 7702 delegate account: still ECDSA, and says why', async () => {
    const { label } = await receivePqWithLabel({ logs: [log], keys: scanKeys, destination: V.accounts.delegated7702, provider: replay });

    expect(label.spending).toBe('ecdsa');
    expect(label.destination?.label).toBe('classical');
    expect(label.lines[2]).toBe(PQ_LABEL_TEXT.destinationNotPq('classical'));
  });

  it('PQ-only destination counts only when its code is reviewed', async () => {
    const unreviewed = await receivePqWithLabel({ logs: [log], keys: scanKeys, destination: V.accounts.pqOnly, provider: replay });

    expect(unreviewed.label.spending).toBe('ecdsa');

    const report = await readPqAccountFacts(replay, V.accounts.pqOnly);
    const reviewed = await receivePqWithLabel({
      logs: [log],
      keys: scanKeys,
      destination: V.accounts.pqOnly,
      provider: replay,
      reviewedCodeHashes: [report.codeHash!],
    });

    expect(reviewed.label.spending).toBe('post-quantum-after-sweep');
    expect(reviewed.label.lines[1]).toBe(PQ_LABEL_TEXT.spendingAfterSweep('WOTS-keccak256-w16-n32'));
  });

  it.each(['hybrid', 'upgradeable', 'classicalAuthority', 'plainEoa'] as const)('%s destination keeps spending ECDSA', async (name) => {
    const { label } = await receivePqWithLabel({ logs: [log], keys: scanKeys, destination: V.accounts[name], provider: replay });

    expect(label.spending).toBe('ecdsa');
  });

  it('scheme 1 is labelled classical discovery', () => {
    expect(honestPqLabel(1).discovery).toBe('classical');
    expect(honestPqLabel(1).lines[0]).toBe(PQ_LABEL_TEXT.discoveryClassical);
  });

  it('label text has no dashes or "#"', () => {
    const all = [...Object.values(PQ_LABEL_TEXT).filter((v) => typeof v === 'string'), PQ_LABEL_TEXT.spendingAfterSweep('X'), PQ_LABEL_TEXT.destinationNotPq('y')];

    for (const t of all) expect(t).not.toMatch(/[\u2013\u2014#]/);
  });
});
