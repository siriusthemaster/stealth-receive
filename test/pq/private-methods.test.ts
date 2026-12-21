import { describe, expect, it } from 'vitest';

import { KNOWN_POISONING_DELEGATES } from '../../src/poisoning.js';
import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import {
  ANNOUNCEMENT_TOPIC,
  PRIVATE_WALLET_METHODS,
  PrivateMethodRpcError,
  attachPrivateMethods,
  generatePqKeys,
  memoryStorage,
  preparePqPayment,
  type PreparedSweep,
  type PrivateReceiveAddressResult,
  type PrivateSweepResult,
  type PrivateSyncResult,
  type PrivateUnlockResult,
  type SafePreparedSweep,
} from '../../src/pq/index.js';

const SIG = `0x${'ab'.repeat(64)}1b`;
const ACCOUNT = '0x1111111111111111111111111111111111111111';
const POISONED = '0x3333333333333333333333333333333333333333';
const ours = generatePqKeys({ signature: SIG });
const word = (hex: string): string => '0x' + hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');

type Log = { topics: string[]; data: string; blockNumber: string; transactionHash: string; logIndex: string };

function mockChain() {
  const logs: Log[] = [];
  const balances = new Map<string, bigint>([[ACCOUNT, 10n ** 18n]]);
  const code = new Map<string, string>([[POISONED, `0xef0100${KNOWN_POISONING_DELEGATES[0]!.slice(2)}`]]);
  let head = 20_000;
  const passthroughCalls: string[] = [];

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
      switch (method) {
        case 'eth_chainId':
          passthroughCalls.push(method);
          return '0x1';
        case 'eth_blockNumber':
          return `0x${head.toString(16)}`;
        case 'eth_getLogs': {
          const f = params[0] as { fromBlock: string; toBlock: string; topics: (string | string[] | null)[] };
          const from = Number(f.fromBlock);
          const to = f.toBlock === 'latest' ? head : Number(f.toBlock);
          return logs.filter(
            (l) =>
              Number(l.blockNumber) >= from &&
              Number(l.blockNumber) <= to &&
              f.topics.every(
                (t, i) =>
                  t === null ||
                  (Array.isArray(t) ? t : [t]).some((x) => l.topics[i]?.toLowerCase() === x.toLowerCase()),
              ),
          );
        }
        case 'eth_getBalance':
          return `0x${(balances.get(String(params[0]).toLowerCase()) ?? 0n).toString(16)}`;
        case 'eth_getCode':
          return code.get(String(params[0]).toLowerCase()) ?? '0x';
        case 'eth_gasPrice':
          return '0x3b9aca00';
        case 'eth_estimateGas':
          return '0x5208';
        default:
          passthroughCalls.push(method);
          return `passthrough:${method}`;
      }
    },
  };

  return { provider, pay, passthroughCalls };
}

describe('attachPrivateMethods: 5-line EIP-1193 private wallet adapter', () => {
  it('forwards standard eth_* methods untouched and exposes all wallet_stealth* methods', async () => {
    const c = mockChain();
    const p = attachPrivateMethods(c.provider, {
      account: ACCOUNT,
      startBlock: 19_900,
      signMessage: async () => SIG,
    });

    expect(p.methods).toEqual(PRIVATE_WALLET_METHODS);
    expect(await p.request({ method: 'eth_chainId' })).toBe('0x1');
    expect(await p.request({ method: 'wallet_customOther' })).toBe('passthrough:wallet_customOther');
    expect(c.passthroughCalls).toEqual(['eth_chainId', 'wallet_customOther']);
  });

  it('unlocks, returns receive address + honest label, syncs payments, and locks cleanly', async () => {
    const c = mockChain();
    const sent = c.pay(ours.metaAddress, 5n * 10n ** 16n, 20_010);
    const storage = memoryStorage();
    const p = attachPrivateMethods(c.provider, {
      account: ACCOUNT,
      startBlock: 20_000,
      storage,
      signMessage: async () => SIG,
    });

    await expect(p.request({ method: 'wallet_stealthReceiveAddress' })).rejects.toThrow(PrivateMethodRpcError);

    const unlocked = (await p.request({ method: 'wallet_stealthUnlock' })) as PrivateUnlockResult;
    expect(unlocked.metaAddress).toBe(ours.metaAddress);
    expect(unlocked.metaUri.startsWith('st:eth:')).toBe(true);
    expect(unlocked.label.spending).toBe('ecdsa');

    const addr = (await p.request({ method: 'wallet_stealthReceiveAddress' })) as PrivateReceiveAddressResult;
    expect(addr.metaAddress).toBe(ours.metaAddress);
    expect(addr.metaUri).toBe(unlocked.metaUri);

    const synced = (await p.request({ method: 'wallet_stealthSync' })) as PrivateSyncResult;
    expect(synced.newPayments).toHaveLength(1);
    expect(synced.newPayments[0]!.stealthAddress.toLowerCase()).toBe(sent.stealthAddress.toLowerCase());

    const stored = (await p.request({ method: 'wallet_stealthPayments' })) as unknown[];
    expect(stored).toHaveLength(1);

    // Storage must remain free of secret keys.
    expect(JSON.stringify(storage.dump())).not.toContain(ours.masterKey.slice(2));

    expect(await p.request({ method: 'wallet_stealthLock' })).toEqual({ locked: true });
    expect(p.kit.locked).toBe(true);
    await expect(p.request({ method: 'wallet_stealthReceiveAddress' })).rejects.toThrow(PrivateMethodRpcError);
  });

  it('prepares sends without unlock and validates amountWei / target params', async () => {
    const c = mockChain();
    const p = attachPrivateMethods(c.provider, {
      account: ACCOUNT,
      startBlock: 20_000,
      signMessage: async () => SIG,
    });

    const prepared = (await p.request({
      method: 'wallet_stealthPrepareSend',
      params: [{ metaAddress: ours.metaAddress, amountWei: '10000000000000000' }],
    })) as { schemeId: number; sendTx: { value: string }; announceTx: { data: string } };
    expect(prepared.schemeId).toBe(3);
    expect(prepared.sendTx.value).toBe('0x2386f26fc10000');

    await expect(
      p.request({ method: 'wallet_stealthPrepareSend', params: [{ metaAddress: ours.metaAddress, amountWei: '-1' }] }),
    ).rejects.toMatchObject({ code: -32602 });

    await expect(
      p.request({ method: 'wallet_stealthPrepareSend', params: [{ amountWei: '1000' }] }),
    ).rejects.toMatchObject({ code: -32602 });
  });

  it('strips privateKey from wallet_stealthPrepareSweep and keeps signing inside sendSweep', async () => {
    const c = mockChain();
    const sent = c.pay(ours.metaAddress, 5n * 10n ** 16n, 20_010);
    const seenSweeps: PreparedSweep[] = [];

    const p = attachPrivateMethods(c.provider, {
      account: ACCOUNT,
      startBlock: 20_000,
      signMessage: async () => SIG,
      sendSweep: async (sweep) => {
        seenSweeps.push(sweep);
        return '0x' + '99'.repeat(32);
      },
    });

    await p.request({ method: 'wallet_stealthUnlock' });
    await p.request({ method: 'wallet_stealthSync' });

    const safe = (await p.request({
      method: 'wallet_stealthPrepareSweep',
      params: [{ stealthAddress: sent.stealthAddress, blockNumber: 20_010 }],
    })) as SafePreparedSweep & { privateKey?: unknown };

    expect(safe.privateKey).toBeUndefined();
    expect('privateKey' in safe).toBe(false);
    expect(safe.tx.from.toLowerCase()).toBe(sent.stealthAddress.toLowerCase());
    expect(safe.destination.warning).toBeNull();

    // Sweeping to a poisoned EIP-7702 destination is blocked by default.
    await expect(
      p.request({
        method: 'wallet_stealthSweep',
        params: [{ stealthAddress: sent.stealthAddress, blockNumber: 20_010, to: POISONED }],
      }),
    ).rejects.toMatchObject({ code: -32000 });
    expect(seenSweeps).toHaveLength(0);

    // Sweeping to the clean account succeeds through sendSweep without returning privateKey.
    const swept = (await p.request({
      method: 'wallet_stealthSweep',
      params: [{ stealthAddress: sent.stealthAddress, blockNumber: 20_010 }],
    })) as PrivateSweepResult & { privateKey?: unknown };

    expect(swept.txHash).toBe('0x' + '99'.repeat(32));
    expect(swept.privateKey).toBeUndefined();
    expect('privateKey' in swept).toBe(false);
    expect(seenSweeps).toHaveLength(1);
    expect(seenSweeps[0]!.privateKey.startsWith('0x')).toBe(true);
  });

  it('refuses wallet_stealthSweep cleanly when sendSweep is not configured', async () => {
    const c = mockChain();
    const sent = c.pay(ours.metaAddress, 5n * 10n ** 16n, 20_010);
    const p = attachPrivateMethods(c.provider, {
      account: ACCOUNT,
      startBlock: 20_000,
      signMessage: async () => SIG,
    });

    await p.request({ method: 'wallet_stealthUnlock' });
    await expect(
      p.request({
        method: 'wallet_stealthSweep',
        params: [{ stealthAddress: sent.stealthAddress, blockNumber: 20_010 }],
      }),
    ).rejects.toMatchObject({ code: -32000 });
  });
});
