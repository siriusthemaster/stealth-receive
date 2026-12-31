import { describe, expect, it } from 'vitest';

import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import { ANNOUNCEMENT_TOPIC, createStealthWalletKit, generatePqKeys, memoryStorage, preparePqPayment } from '../../src/pq/index.js';

const SIG = `0x${'ab'.repeat(64)}1b`;
const ACCOUNT = '0x1111111111111111111111111111111111111111';
const ours = generatePqKeys({ signature: SIG });
const word = (hex: string): string => '0x' + hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const hex = (n: number): string => `0x${n.toString(16)}`;

type Log = { topics: string[]; data: string; blockNumber: string; transactionHash: string; logIndex: string };

function payment(block: number): { address: string; log: Log } {
  const p = preparePqPayment({ metaAddress: ours.metaAddress, amountWei: 10n ** 16n });

  return {
    address: p.stealthAddress.toLowerCase(),
    log: {
      topics: [ANNOUNCEMENT_TOPIC, word('3'), word(p.stealthAddress), word('0xcafe')],
      data: toHex(encodeArguments([abiBytes(fromHex(p.ephemeralPubKey)), abiBytes(fromHex(p.metadata))])),
      blockNumber: hex(block),
      transactionHash: word(hex(block)),
      logIndex: '0x0',
    },
  };
}

/** A wallet provider over several chains. `before` runs ahead of every answer: it can switch the chain or throw. */
function wallet(chains: Record<number, { head: number; logs: Log[] }>, active: number) {
  const w = {
    active,
    calls: [] as string[],
    before: (_method: string): void => {},
    async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
      w.calls.push(method);
      w.before(method);
      const c = chains[w.active]!;
      if (method === 'eth_chainId') return hex(w.active);
      if (method === 'eth_blockNumber') return hex(c.head);
      if (method === 'eth_getLogs') {
        const f = params[0] as { fromBlock: string; toBlock: string };

        return c.logs.filter((l) => Number(l.blockNumber) >= Number(f.fromBlock) && Number(l.blockNumber) <= Number(f.toBlock));
      }
      throw new Error(`unexpected ${method}`);
    },
  };

  return w;
}

const addresses = (ps: { stealthAddress: string }[]): string[] => ps.map((p) => p.stealthAddress.toLowerCase());

describe('wallet kit: the stored scan state always belongs to the chain that was scanned', () => {
  it('a failed eth_chainId read is an error, not an empty payment list', async () => {
    const a = payment(150);
    const w = wallet({ 1: { head: 200, logs: [a.log] } }, 1);
    const storage = memoryStorage();
    const kit = createStealthWalletKit({ provider: w, storage, account: ACCOUNT, startBlock: 100 });
    kit.unlock(SIG);
    await kit.sync();
    const saved = storage.dump();

    for (const failure of [new Error('request timed out'), Object.assign(new Error('disconnected'), { code: 4900 })]) {
      w.before = (m) => {
        if (m === 'eth_chainId') throw failure;
      };
      await expect(kit.payments()).rejects.toBe(failure);
      await expect(kit.sync()).rejects.toBe(failure);
      expect(storage.dump()).toEqual(saved);
    }

    w.before = () => {};
    expect(addresses(await kit.payments())).toEqual([a.address]);
    expect((await kit.sync()).newPayments).toEqual([]);
  });

  it('an empty or malformed eth_chainId answer is an error too', async () => {
    for (const answer of [null, undefined, '', '0x', '0x0', 'mainnet', {}]) {
      const w = wallet({ 1: { head: 200, logs: [] } }, 1);
      const provider = { request: async (r: { method: string; params?: unknown[] }) => (r.method === 'eth_chainId' ? answer : w.request(r)) };
      const kit = createStealthWalletKit({ provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 100 });
      await expect(kit.payments()).rejects.toThrow(/eth_chainId/);
    }
  });

  it('a provider without eth_chainId still works, and an explicit chainId never asks for it', async () => {
    const a = payment(150);
    for (const error of [{ code: -32601 }, { code: 4200 }, { cause: { code: -32601 } }]) {
      const w = wallet({ 1: { head: 200, logs: [a.log] } }, 1);
      w.before = (m) => {
        if (m === 'eth_chainId') throw Object.assign(new Error('no'), error);
      };
      const kit = createStealthWalletKit({ provider: w, storage: memoryStorage(), account: ACCOUNT, startBlock: 100 });
      kit.unlock(SIG);
      expect(addresses((await kit.sync()).newPayments)).toEqual([a.address]);
      expect(addresses(await kit.payments())).toEqual([a.address]);
    }

    const w = wallet({ 1: { head: 200, logs: [a.log] } }, 1);
    const kit = createStealthWalletKit({ provider: w, storage: memoryStorage(), account: ACCOUNT, chainId: 1, startBlock: 100 });
    kit.unlock(SIG);
    await kit.sync();
    expect(w.calls).not.toContain('eth_chainId');
  });

  it('a chain switch right after the head was read does not move the other chain past its own head', async () => {
    const early = payment(150);
    const late = payment(900);
    const mainnet = { head: 200, logs: [early.log] };
    // Chain 8453 is far ahead of chain 1, as Base is ahead of Ethereum.
    const w = wallet({ 1: mainnet, 8453: { head: 5_000, logs: [] } }, 8453);
    const kit = createStealthWalletKit({ provider: w, storage: memoryStorage(), account: ACCOUNT, startBlock: 100 });
    kit.unlock(SIG);

    let armed = true;
    const answer = w.request;
    w.request = async (r) => {
      const out = await answer(r);
      if (armed && r.method === 'eth_blockNumber') {
        armed = false;
        w.active = 1;
      }

      return out;
    };
    await kit.sync().catch(() => {});

    mainnet.head = 1_000;
    mainnet.logs.push(late.log);
    await kit.sync();
    expect(addresses(await kit.payments())).toEqual([early.address, late.address]);
  });

  it('a chain switch during the scan stores nothing from the wrong chain, and the next sync finds the payment', async () => {
    const onMainnet = payment(450);
    const onBase = payment(350);
    const w = wallet({ 1: { head: 500, logs: [onMainnet.log] }, 8453: { head: 500, logs: [onBase.log] } }, 1);
    const kit = createStealthWalletKit({ provider: w, storage: memoryStorage(), account: ACCOUNT, startBlock: 0, pageSize: 100 });
    kit.unlock(SIG);

    let reads = 0;
    w.before = (m) => {
      if (m === 'eth_getLogs' && ++reads === 3) w.active = 8453;
    };
    await expect(kit.sync()).rejects.toThrow(/chain changed/);

    w.before = () => {};
    w.active = 1;
    const back = await kit.sync();
    expect(back.scannedFrom).toBe(200); // the two pages read on chain 1 are kept
    expect(addresses(await kit.payments())).toEqual([onMainnet.address]);

    w.active = 8453;
    await kit.sync();
    expect(addresses(await kit.payments())).toEqual([onBase.address]);
  });
});
