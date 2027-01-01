import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import { describe, expect, it } from 'vitest';

import { COMMITMENTS_SEPOLIA, buildCommitKeysTx } from '../../src/commitments.js';
import { KNOWN_POISONING_DELEGATES } from '../../src/poisoning.js';
import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import {
  ANNOUNCEMENT_TOPIC,
  KEY_DERIVATION_MESSAGE,
  REGISTRY,
  createStealthWalletKit,
  generatePqKeys,
  memoryStorage,
  preparePqPayment,
  StealthError,
} from '../../src/pq/index.js';

const SIG = `0x${'ab'.repeat(64)}1b`;
const ACCOUNT = '0x1111111111111111111111111111111111111111';
const FRESH = '0x2222222222222222222222222222222222222222';
const POISONED = '0x3333333333333333333333333333333333333333';
const ours = generatePqKeys({ signature: SIG });
const theirs = generatePqKeys({ master: `0x${'0c'.repeat(32)}` });
const word = (hex: string): string => '0x' + hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const addressOfKey = (sk: string): string => toHex(keccak_256(secp256k1.getPublicKey(fromHex(sk), false).slice(1)).slice(12));

type Log = { topics: string[]; data: string; blockNumber: string; transactionHash: string; logIndex: string };

/** A tiny chain: announcement logs by block, balances, code, and a node that refuses ranges over 1000 blocks. */
function chain() {
  const logs: Log[] = [];
  const balances = new Map<string, bigint>([[ACCOUNT, 10n ** 18n]]);
  const code = new Map<string, string>([[POISONED, `0xef0100${KNOWN_POISONING_DELEGATES[0]!.slice(2)}`]]);
  let head = 20_000;
  const calls: string[] = [];

  const pay = (meta: string, amountWei: bigint, block: number) => {
    const p = preparePqPayment({ metaAddress: meta, amountWei });
    logs.push({
      topics: [ANNOUNCEMENT_TOPIC, word('3'), word(p.stealthAddress), word('0xcafe')],
      data: toHex(encodeArguments([abiBytes(fromHex(p.ephemeralPubKey)), abiBytes(fromHex(p.metadata))])),
      blockNumber: `0x${block.toString(16)}`,
      transactionHash: word(`${block.toString(16)}${logs.length}`),
      logIndex: '0x0',
    });
    balances.set(p.stealthAddress.toLowerCase(), amountWei);
    head = Math.max(head, block);

    return p;
  };

  const provider = {
    async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
      calls.push(method);
      switch (method) {
        case 'eth_blockNumber':
          return `0x${head.toString(16)}`;
        case 'eth_getLogs': {
          const f = params[0] as { fromBlock: string; toBlock: string; topics: (string | string[] | null)[] };
          const from = Number(f.fromBlock);
          const to = f.toBlock === 'latest' ? head : Number(f.toBlock);
          if (to - from + 1 > 1000) throw Object.assign(new Error('query exceeds max block range 1000'), { code: -32600 });
          return logs.filter((l) => Number(l.blockNumber) >= from && Number(l.blockNumber) <= to && f.topics.every((t: string | string[] | null, i: number) => t === null || (Array.isArray(t) ? t : [t]).some((x) => l.topics[i]?.toLowerCase() === x.toLowerCase())));
        }
        case 'eth_getBalance':
          return `0x${(balances.get(String(params[0]).toLowerCase()) ?? 0n).toString(16)}`;
        case 'eth_getCode':
          return code.get(String(params[0]).toLowerCase()) ?? '0x';
        case 'eth_gasPrice':
          return '0x3b9aca00';
        case 'eth_estimateGas': {
          const to = String((params[0] as { to: string }).to).toLowerCase();
          // Glamsterdam: a first transfer to a never-used address pays for the new account.
          return balances.has(to) || code.has(to) ? '0x5208' : `0x${(204_600).toString(16)}`;
        }
        default:
          throw Object.assign(new Error(`unexpected ${method}`), { code: -32601 });
      }
    },
  };

  return { provider, pay, logs, calls, setHead: (h: number) => (head = h) };
}

describe('wallet kit: one-day ERC-8441 receive integration', () => {
  it('unlock derives the keys from one signature and returns the registration tx', () => {
    const c = chain();
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

    expect(kit.keyRequest().message).toBe(KEY_DERIVATION_MESSAGE);
    expect(kit.locked).toBe(true);
    const u = kit.unlock(SIG);
    expect(kit.locked).toBe(false);
    expect(u.metaAddress).toBe(ours.metaAddress);
    expect(u.metaUri.startsWith('st:eth:0x')).toBe(true);
    expect(u.registerTx.to).toBe(REGISTRY);
    expect(u.registerTx.data.length).toBeGreaterThan(2 + 2 * 1250);
    expect(u.commitTx).toBeNull();

    const withCommit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 0, commitmentsRegistry: COMMITMENTS_SEPOLIA });
    const w = withCommit.unlock(SIG);
    expect(w.commitTx).toEqual(buildCommitKeysTx({ registry: COMMITMENTS_SEPOLIA, meta: ours.metaAddress }));
  });

  it('sync finds our payments among others, halves refused ranges, persists only public data', async () => {
    const c = chain();
    const mine = [c.pay(ours.metaAddress, 10n ** 16n, 10_050), c.pay(ours.metaAddress, 3n * 10n ** 15n, 14_000), c.pay(ours.metaAddress, 10n ** 15n, 19_999)];
    c.pay(theirs.metaAddress, 10n ** 16n, 12_000);
    c.pay(theirs.metaAddress, 10n ** 16n, 19_000);
    const storage = memoryStorage();
    const kit = createStealthWalletKit({ provider: c.provider, storage, account: ACCOUNT, startBlock: 10_000 });

    kit.unlock(SIG);
    const r = await kit.sync();

    expect(r.newPayments.map((p) => p.stealthAddress.toLowerCase())).toEqual(mine.map((p) => p.stealthAddress.toLowerCase()));
    expect(r.newPayments.map((p) => p.amountWei)).toEqual(['10000000000000000', '3000000000000000', '1000000000000000']);
    expect(r.newPayments[1]!.blockNumber).toBe(14_000);
    expect(r.label.spending).toBe('ecdsa');
    expect(r.scannedTo).toBe(20_000);

    const dump = JSON.stringify(storage.dump()).toLowerCase();
    expect(Number(Object.entries(storage.dump()).find(([k]) => k.endsWith(':page'))![1])).toBeLessThanOrEqual(1000);
    for (const secret of [ours.masterKey, ours.trackingKey]) expect(dump.includes(secret.slice(2).toLowerCase())).toBe(false);
    expect(dump.includes('stealthprivatekey')).toBe(false);
  });

  it('a second session resumes from the cursor and returns only what is new', async () => {
    const c = chain();
    c.pay(ours.metaAddress, 10n ** 16n, 10_500);
    const storage = memoryStorage();
    const a = createStealthWalletKit({ provider: c.provider, storage, account: ACCOUNT, startBlock: 10_000 });

    a.unlock(SIG);
    expect((await a.sync()).newPayments).toHaveLength(1);
    a.lock();

    const late = c.pay(ours.metaAddress, 2n * 10n ** 16n, 20_400);
    const b = createStealthWalletKit({ provider: c.provider, storage, account: ACCOUNT, startBlock: 10_000 });
    b.unlock(SIG);
    const r = await b.sync();

    expect(r.scannedFrom).toBe(20_001);
    expect(r.newPayments.map((p) => p.stealthAddress)).toEqual([late.stealthAddress]);
    expect(await b.payments()).toHaveLength(2);
  });

  it('finds a payment that a node behind the head left out: 3 minutes of blocks are read again, at least 64', async () => {
    for (const [chainId, depth] of [[undefined, 64], [1, 64], [8453, 900], [42161, 720], [4663, 1_800], [137, 64]] as const) {
      for (const [back, found] of [[0, 1], [depth - 1, 1], [depth, 0]] as const) {
        const c = chain();
        const opts = { provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000, ...(chainId === undefined ? {} : { chainId }) };
        const kit = createStealthWalletKit(opts);

        kit.unlock(SIG);
        expect((await kit.sync()).newPayments).toHaveLength(0); // up to 20_000: the logs of the newest blocks were not there yet, no error

        const p = c.pay(ours.metaAddress, 10n ** 16n, 20_000 - back);
        c.setHead(20_003);
        const r = await kit.sync();

        expect(r.newPayments.map((x) => x.stealthAddress), `chain ${chainId}, ${back} blocks back`).toEqual(found ? [p.stealthAddress] : []);
        expect(r.scannedFrom).toBe(20_001);
        expect((await kit.sync()).newPayments).toHaveLength(0); // new only once
        expect(await kit.payments()).toHaveLength(found);
      }
    }
  });

  it('updates the block of a payment a reorg moved, so prepareSweep still works', async () => {
    for (const to of [19_997, 20_002]) {
      const c = chain();
      const p = c.pay(ours.metaAddress, 10n ** 17n, 20_000);
      const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

      kit.unlock(SIG);
      expect((await kit.sync()).newPayments).toHaveLength(1);
      c.logs[0]!.blockNumber = `0x${to.toString(16)}`;
      c.setHead(20_005);
      expect((await kit.sync()).newPayments).toHaveLength(0);

      const [stored] = await kit.payments();
      expect(stored!.blockNumber).toBe(to);
      expect(stored!.amountWei).toBe((10n ** 17n).toString());
      expect((await kit.prepareSweep(stored!, { to: FRESH })).tx.from.toLowerCase()).toBe(p.stealthAddress.toLowerCase());
    }
  });

  it('drops a tiny page size saved by an earlier version', async () => {
    const c = chain();
    const storage = memoryStorage();
    const kit = createStealthWalletKit({ provider: c.provider, storage, account: ACCOUNT, chainId: 8453, startBlock: 10_000, pageSize: 1000 });

    kit.unlock(SIG);
    await kit.sync();
    const key = Object.keys(storage.dump()).find((k) => k.endsWith(':cursor'))!.replace(/cursor$/, 'page');
    storage.set(key, '1');
    c.pay(ours.metaAddress, 1n, 19_101); // 900 blocks before the cursor
    const r = await kit.sync();
    expect(r.newPayments).toHaveLength(1);
    expect(r.pages).toBe(1);

    storage.set(key, '9'); // a real limit is kept, and blocks read before use at most 20 pages
    expect((await kit.sync()).pages).toBe(20);
  });

  it('a node that refuses large pages: at most 20 pages for blocks read before, a skipped payment keeps its block', async () => {
    const c = chain();
    const p = c.pay(ours.metaAddress, 1n, 19_200);
    let requests = 0;
    const provider = {
      async request(a: { method: string; params?: unknown[] }): Promise<unknown> {
        if (a.method === 'eth_getLogs') {
          const f = a.params![0] as { fromBlock: string; toBlock: string };
          if (Number(f.toBlock) - Number(f.fromBlock) + 1 > cap) throw new Error('block range too large');
          requests++;
        }
        return c.provider.request(a);
      },
    };
    let cap = 1000;
    const kit = createStealthWalletKit({ provider, storage: memoryStorage(), account: ACCOUNT, chainId: 8453, startBlock: 10_000, pageSize: 1000 });

    kit.unlock(SIG);
    expect((await kit.sync()).newPayments).toHaveLength(1);
    c.logs.push({ ...c.logs[0]!, blockNumber: `0x${(20_003).toString(16)}` }); // announced again
    c.setHead(20_005);
    cap = 10;
    requests = 0;
    const r = await kit.sync();
    expect(r.scannedTo).toBe(20_005);
    expect(requests).toBeLessThanOrEqual(22);
    expect(await kit.payments()).toEqual([expect.objectContaining({ stealthAddress: p.stealthAddress, blockNumber: 19_200 })]);
  });

  it('rereadBlocks: 0 turns it off, never before startBlock, the cursor never moves back, bad values are rejected', async () => {
    const c = chain();
    const storage = memoryStorage();
    const base = { provider: c.provider, storage, account: ACCOUNT };
    const kit = createStealthWalletKit({ ...base, startBlock: 19_990 });

    kit.unlock(SIG);
    await kit.sync();
    c.pay(ours.metaAddress, 1n, 19_980); // before startBlock
    c.setHead(19_995); // a node behind the cursor
    expect((await kit.sync()).newPayments).toHaveLength(0);
    expect(Object.entries(storage.dump()).find(([k]) => k.endsWith(':cursor'))![1]).toBe('20001');

    c.pay(ours.metaAddress, 1n, 20_000);
    const off = createStealthWalletKit({ ...base, startBlock: 19_990, rereadBlocks: 0 });
    off.unlock(SIG);
    expect((await off.sync()).newPayments).toHaveLength(0);
    expect((await kit.sync()).newPayments).toHaveLength(1);

    for (const rereadBlocks of [-1, 1.5, NaN]) expect(() => createStealthWalletKit({ ...base, startBlock: 0, rereadBlocks })).toThrow(StealthError);
  });

  it('prepareSweep returns the one-time key and an unsigned tx with estimated gas, never a flat 21000', async () => {
    const c = chain();
    const p = c.pay(ours.metaAddress, 10n ** 16n, 10_100);
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

    kit.unlock(SIG);
    const [found] = (await kit.sync()).newPayments;
    await expect(kit.prepareSweep(found!, {} as never)).rejects.toThrow(/explicit destination/);
    await expect(kit.prepareSweep(found!, { to: ACCOUNT })).rejects.toThrow('H1/H3');
    const toAccount = await kit.prepareSweep(found!, { to: ACCOUNT, allowRegistrant: true });
    expect(toAccount.privacyWarnings.length).toBeGreaterThan(0);

    expect(addressOfKey(toAccount.privateKey)).toBe(p.stealthAddress.toLowerCase());
    expect(toAccount.tx.from.toLowerCase()).toBe(p.stealthAddress.toLowerCase());
    expect(toAccount.tx.to).toBe(ACCOUNT);
    expect(BigInt(toAccount.tx.gas)).toBe(21_000n);
    expect(BigInt(toAccount.tx.value) + 21_000n * BigInt(toAccount.tx.maxFeePerGas)).toBe(10n ** 16n);
    expect(toAccount.destination.warning).toBeNull();

    const toFresh = await kit.prepareSweep(found!, { to: FRESH });
    expect(BigInt(toFresh.tx.gas)).toBe(204_600n);
    expect(BigInt(toFresh.tx.value) + 204_600n * BigInt(toFresh.tx.maxFeePerGas)).toBe(10n ** 16n);
  });

  it('prepareSweep leaves room for the L1 data fee and the operator fee on Base, which the node charges on top of gas', async () => {
    const L1_FEE = 40_000_000_000n;
    const OPERATOR_FEE = 7_000n;
    const abiWord = (v: bigint): string => `0x${v.toString(16).padStart(64, '0')}`;
    const setup = async (chainId: number, amountWei: bigint, answer: (data: string) => unknown) => {
      const c = chain();
      c.pay(ours.metaAddress, amountWei, 10_100);
      const oracleCalls: { to: string; data: string }[] = [];
      const provider = {
        request: async (r: { method: string; params?: unknown[] }) => {
          if (r.method !== 'eth_call') return c.provider.request(r);
          const call = r.params![0] as { to: string; data: string };
          oracleCalls.push(call);
          return answer(call.data);
        },
      };
      const kit = createStealthWalletKit({ provider, storage: memoryStorage(), account: ACCOUNT, chainId, startBlock: 10_000 });
      kit.unlock(SIG);
      const [found] = (await kit.sync()).newPayments;
      return { sweep: () => kit.prepareSweep(found!, { to: FRESH }), oracleCalls };
    };
    const fees = (data: string): string => {
      if (data.startsWith('0xf1c7a58b')) return abiWord(L1_FEE); // getL1FeeUpperBound(uint256)
      if (data.startsWith('0x275aedd2')) return abiWord(OPERATOR_FEE); // getOperatorFee(uint256)
      throw new Error(`unexpected eth_call ${data}`);
    };
    const balance = 10n ** 16n;

    const base = await setup(8453, balance, fees);
    const { tx } = await base.sweep();
    const execution = BigInt(tx.gas) * BigInt(tx.maxFeePerGas);
    // The op-geth balance check (buyGas): value + gas * maxFeePerGas + L1 cost + operator cost <= balance.
    expect(BigInt(tx.value) + execution + L1_FEE + OPERATOR_FEE).toBeLessThanOrEqual(balance);
    // Twice the L1 fee, as for the gas price: it can rise before the transaction is sent. No more than that stays behind.
    expect(BigInt(tx.value)).toBe(balance - execution - 2n * L1_FEE - OPERATOR_FEE);
    expect(new Set(base.oracleCalls.map((x) => x.to))).toEqual(new Set(['0x420000000000000000000000000000000000000F']));
    expect(base.oracleCalls.map((x) => x.data)).toContain(`0x275aedd2${abiWord(BigInt(tx.gas)).slice(2)}`);

    // Covers the gas, but not the rollup fees.
    await expect((await setup(8453, execution + L1_FEE, fees)).sweep()).rejects.toThrow(/does not cover the fee/);

    // A fee that could not be read is an error, never a fee of 0.
    for (const bad of ['0x', '', null, [], '0x0']) {
      await expect((await setup(8453, balance, () => bad)).sweep(), JSON.stringify(bad)).rejects.toThrow(/rollup fee/);
    }

    // Ethereum and Arbitrum have no such fee next to eth_estimateGas: nothing is asked and nothing stays behind.
    for (const chainId of [1, 42161]) {
      const other = await setup(chainId, balance, fees);
      const r = (await other.sweep()).tx;
      expect(BigInt(r.value) + BigInt(r.gas) * BigInt(r.maxFeePerGas)).toBe(balance);
      expect(other.oracleCalls).toEqual([]);
    }
  });

  it('prepareSweep warns about a poisoned EIP-7702 destination', async () => {
    const c = chain();
    c.pay(ours.metaAddress, 10n ** 16n, 10_100);
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

    kit.unlock(SIG);
    const [found] = (await kit.sync()).newPayments;
    const s = await kit.prepareSweep(found!, { to: POISONED });

    expect(s.destination.knownPoisoning).toBe(true);
    expect(s.destination.warning).not.toBeNull();
  });

  it('refuses to sweep an address that is not ours, or a balance below the fee', async () => {
    const c = chain();
    const other = c.pay(theirs.metaAddress, 10n ** 16n, 10_100);
    const dust = c.pay(ours.metaAddress, 1000n, 10_200);
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

    kit.unlock(SIG);
    await kit.sync();
    await expect(kit.prepareSweep({ stealthAddress: other.stealthAddress }, { to: FRESH })).rejects.toThrow(/sync first/);
    await expect(kit.prepareSweep({ stealthAddress: other.stealthAddress, blockNumber: 10_100 }, { to: FRESH })).rejects.toThrow(StealthError);
    await expect(kit.prepareSweep({ stealthAddress: dust.stealthAddress }, { to: FRESH })).rejects.toThrow(/does not cover the fee/);
  });

  it('lock() zero-fills the keys; sync and sweep need unlock again; reads never sign or send', async () => {
    const c = chain();
    c.pay(ours.metaAddress, 10n ** 16n, 10_100);
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

    kit.unlock(SIG);
    await kit.sync();
    kit.lock();
    expect(kit.locked).toBe(true);
    await expect(kit.sync()).rejects.toThrow(/locked/);
    await expect(kit.prepareSweep({ stealthAddress: ACCOUNT, blockNumber: 10_100 }, { to: FRESH })).rejects.toThrow(/locked/);
    kit.unlock(SIG);
    expect((await kit.payments()).length).toBe(1);
    expect(c.calls.some((m) => /send|sign/i.test(m))).toBe(false);
  });

  it('prepareSend pays someone else without unlocking', () => {
    const kit = createStealthWalletKit({ provider: chain().provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 0 });
    const p = kit.prepareSend({ metaAddress: theirs.metaUri, amountWei: 5n * 10n ** 15n });

    expect(p.sendTx.value).toBe('0x11c37937e08000');
    expect(p.announceTx.data.length).toBeGreaterThan(2 + 2 * 1121);
  });
});
