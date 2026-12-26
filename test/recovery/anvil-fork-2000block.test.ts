import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createServer } from 'node:net';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { secp256k1 } from '@noble/curves/secp256k1';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { publicKeyToAddress } from '../../src/meta.js';
import { ANNOUNCER } from '../../src/pq/constants.js';
import {
  generateHybridKeys,
  hybridAnnouncementLogFilter,
  prepareHybridPayment,
  scanHybridLogs,
  type HybridLog,
} from '../../src/pq/hybrid.js';

/**
 * Minimal ERC-5564 Announcer runtime bytecode (solc 0.8.24, cancun, optimizer 200).
 * Implements `announce(uint256,address,bytes,bytes)` emitting
 * `Announcement(uint256 indexed,address indexed,address indexed,bytes,bytes)`.
 */
const ERC5564_ANNOUNCER_RUNTIME_BYTECODE =
  '0x608060405234801561000f575f80fd5b5060043610610029575f3560e01c80634d1f95831461002d575b5f80fd5b61004061003b3660046100e1565b610042565b005b336001600160a01b0316856001600160a01b0316877f5f0eab8057630ba7676c49b4f21a0231414e79474595be8e4c432fbf6bf0f4e78787878760405161008c949392919061019a565b60405180910390a4505050505050565b5f8083601f8401126100ac575f80fd5b50813567ffffffffffffffff8111156100c3575f80fd5b6020830191508360208285010111156100da575f80fd5b9250929050565b5f805f805f80608087890312156100f6575f80fd5b8635955060208701356001600160a01b0381168114610113575f80fd5b9450604087013567ffffffffffffffff8082111561012f575f80fd5b61013b8a838b0161009c565b90965094506060890135915080821115610153575f80fd5b5061016089828a0161009c565b979a9699509497509295939492505050565b81835281816020850137505f828201602090810191909152601f909101601f19169091010190565b604081525f6101ad604083018688610172565b82810360208401526101c0818587610172565b97965050505050505056fea2646970667358221220ecb59e1dc63b811601c617840641042bcc0181fe4409fcb37e63e5f759c6906764736f6c63430008180033';

const SKIP_LIVE = process.env.SKIP_LIVE === '1';

function findAnvilBin(): string | null {
  if (process.env.ANVIL_BIN && existsSync(process.env.ANVIL_BIN)) return process.env.ANVIL_BIN;
  const foundryBin = join(homedir(), '.foundry', 'bin', 'anvil');
  if (existsSync(foundryBin)) return foundryBin;
  for (const dir of (process.env.PATH ?? '').split(':')) {
    const candidate = join(dir, 'anvil');
    if (dir && existsSync(candidate)) return candidate;
  }
  return null;
}

const ANVIL_BIN = findAnvilBin();
const SHOULD_RUN = !SKIP_LIVE && ANVIL_BIN !== null;

async function pickFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close();
        reject(new Error('failed to bind ephemeral port'));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
  });
}

async function rpcCall<T = unknown>(url: string, method: string, params: unknown[] = []): Promise<T> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status} on ${method}`);
  const json = (await res.json()) as { result?: T; error?: { code: number; message: string } };
  if (json.error) throw new Error(`RPC ${method} error ${json.error.code}: ${json.error.message}`);
  return json.result as T;
}

async function waitForAnvil(url: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await rpcCall<string>(url, 'eth_blockNumber');
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  throw new Error('Timed out waiting for Anvil RPC to start');
}

async function waitForReceipt(url: string, txHash: string): Promise<{ status: string; blockNumber: string }> {
  for (let i = 0; i < 50; i++) {
    const receipt = await rpcCall<{ status: string; blockNumber: string } | null>(url, 'eth_getTransactionReceipt', [txHash]);
    if (receipt) return receipt;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`Timed out waiting for receipt ${txHash}`);
}

function addressFromPrivateKeyHex(privHex: string): string {
  const clean = privHex.replace(/^0x/i, '');
  const point = secp256k1.ProjectivePoint.fromPrivateKey(clean);
  return publicKeyToAddress(point);
}

describe.skipIf(!SHOULD_RUN)('PR #495 Anvil 2000+ block empty-state recovery & foreign-key negative', () => {
  let anvilProc: ChildProcess | null = null;
  let rpcUrl = '';
  let sender = '';
  let startBlock = 0;
  let endBlock = 0;

  const ALICE_MASTER = '0x' + '11'.repeat(32);
  const DECOY_MASTER = '0x' + '22'.repeat(32);
  const FOREIGN_MASTER = '0x' + '99'.repeat(32);

  const expectedAlicePayments: Array<{
    schemeId: 1 | 3;
    stealthAddress: string;
    amountWei: bigint;
    announceBlock: number;
  }> = [];

  beforeAll(async () => {
    const port = await pickFreePort();
    rpcUrl = `http://127.0.0.1:${port}`;
    const args = ['--host', '127.0.0.1', '--port', String(port), '--silent'];
    if (process.env.ANVIL_FORK_URL) {
      args.push('--fork-url', process.env.ANVIL_FORK_URL);
    }

    anvilProc = spawn(ANVIL_BIN!, args, { stdio: 'ignore' });
    await waitForAnvil(rpcUrl);

    const accounts = await rpcCall<string[]>(rpcUrl, 'eth_accounts');
    sender = accounts[0]!;

    // Ensure canonical ERC-5564 Announcer bytecode is deployed at ANNOUNCER
    const code = await rpcCall<string>(rpcUrl, 'eth_getCode', [ANNOUNCER, 'latest']);
    if (!code || code === '0x') {
      await rpcCall(rpcUrl, 'anvil_setCode', [ANNOUNCER, ERC5564_ANNOUNCER_RUNTIME_BYTECODE]);
    }

    startBlock = parseInt(await rpcCall<string>(rpcUrl, 'eth_blockNumber'), 16);

    const alice = generateHybridKeys({ master: ALICE_MASTER });
    const decoy = generateHybridKeys({ master: DECOY_MASTER });

    async function executePayment(
      metaAddress: string,
      amountWei: bigint,
      recordForAlice: boolean,
    ): Promise<void> {
      const payment = prepareHybridPayment({ recipient: metaAddress, amountWei });

      const sendHash = await rpcCall<string>(rpcUrl, 'eth_sendTransaction', [
        { from: sender, to: payment.sendTx.to, value: payment.sendTx.value, data: payment.sendTx.data },
      ]);
      const sendRcpt = await waitForReceipt(rpcUrl, sendHash);
      expect(sendRcpt.status).toBe('0x1');

      const annHash = await rpcCall<string>(rpcUrl, 'eth_sendTransaction', [
        { from: sender, to: payment.announceTx.to, value: payment.announceTx.value, data: payment.announceTx.data },
      ]);
      const annRcpt = await waitForReceipt(rpcUrl, annHash);
      expect(annRcpt.status).toBe('0x1');

      if (recordForAlice) {
        expectedAlicePayments.push({
          schemeId: payment.schemeId,
          stealthAddress: payment.stealthAddress,
          amountWei,
          announceBlock: parseInt(annRcpt.blockNumber, 16),
        });
      }
    }

    // Batch 1: Scheme 3 (ML-KEM-1024), Scheme 1 (secp256k1), and decoy Scheme 3
    await executePayment(alice.pq.metaAddress, 250_000_000_000_000_000n, true); // 0.25 ETH
    await executePayment(alice.classic!.metaAddress, 150_000_000_000_000_000n, true); // 0.15 ETH
    await executePayment(decoy.pq.metaAddress, 50_000_000_000_000_000n, false); // 0.05 ETH decoy

    // Advance 1,024 blocks
    await rpcCall(rpcUrl, 'anvil_mine', ['0x400']);

    // Batch 2: Another Scheme 3 (ML-KEM-1024) payment after 1,024 blocks
    await executePayment(alice.pq.metaAddress, 400_000_000_000_000_000n, true); // 0.40 ETH

    // Advance another 1,024 blocks (total > 2,048 blocks)
    await rpcCall(rpcUrl, 'anvil_mine', ['0x400']);

    endBlock = parseInt(await rpcCall<string>(rpcUrl, 'eth_blockNumber'), 16);
  }, 60_000);

  afterAll(() => {
    if (anvilProc && !anvilProc.killed) {
      anvilProc.kill('SIGTERM');
    }
  });

  async function fetchChunkedLogs(fromBlock: number, toBlock: number, chunkSize = 500): Promise<HybridLog[]> {
    const allLogs: HybridLog[] = [];
    for (let cursor = fromBlock; cursor <= toBlock; cursor += chunkSize) {
      const upper = Math.min(toBlock, cursor + chunkSize - 1);
      const filter = hybridAnnouncementLogFilter({ fromBlock: cursor, toBlock: upper });
      const chunk = await rpcCall<HybridLog[]>(rpcUrl, 'eth_getLogs', [filter]);
      allLogs.push(...chunk);
    }
    return allLogs;
  }

  it('recovers all Scheme 3 (ML-KEM-1024) and Scheme 1 payments from empty state + keys alone after 2,048+ blocks', async () => {
    expect(endBlock - startBlock).toBeGreaterThanOrEqual(2048);

    // Fresh derivation from keys alone (zero cached state, zero cursor)
    const freshAlice = generateHybridKeys({ master: ALICE_MASTER });
    const logs = await fetchChunkedLogs(startBlock, endBlock, 500);

    // 4 total announcements emitted on-chain (3 for Alice + 1 for decoy)
    expect(logs.length).toBe(4);

    const recovered = scanHybridLogs(
      logs,
      { pq: freshAlice.pq, classic: freshAlice.classic! },
      { withKeys: true },
    );

    expect(recovered).toHaveLength(expectedAlicePayments.length);
    expect(recovered.filter((p) => p.schemeId === 3)).toHaveLength(2);
    expect(recovered.filter((p) => p.schemeId === 1)).toHaveLength(1);

    let totalRecoveredWei = 0n;
    for (const expected of expectedAlicePayments) {
      const match = recovered.find(
        (r) => r.stealthAddress.toLowerCase() === expected.stealthAddress.toLowerCase(),
      );
      expect(match).toBeDefined();
      expect(match!.schemeId).toBe(expected.schemeId);
      expect(match!.blockNumber).toBe(expected.announceBlock);
      expect(match!.amountWei).toBe(expected.amountWei);

      // Verify live on-chain ETH balance at recovered stealth address
      const balHex = await rpcCall<string>(rpcUrl, 'eth_getBalance', [match!.stealthAddress, 'latest']);
      const onChainBalance = BigInt(balHex);
      expect(onChainBalance).toBe(expected.amountWei);
      totalRecoveredWei += onChainBalance;

      // Verify recovered one-time spend key actually controls the recovered stealth address
      expect(match!.stealthPrivateKey).toBeDefined();
      const derivedAddr = addressFromPrivateKeyHex(match!.stealthPrivateKey!);
      expect(derivedAddr.toLowerCase()).toBe(match!.stealthAddress.toLowerCase());
    }

    expect(totalRecoveredWei).toBe(800_000_000_000_000_000n);
  }, 60_000);

  it('foreign-key negative: unrelated viewing/spending keys recover 0 payments over the same 2,048+ block range', async () => {
    const foreignKeys = generateHybridKeys({ master: FOREIGN_MASTER });
    const logs = await fetchChunkedLogs(startBlock, endBlock, 500);

    expect(logs.length).toBe(4);

    const recovered = scanHybridLogs(
      logs,
      { pq: foreignKeys.pq, classic: foreignKeys.classic! },
      { withKeys: true },
    );

    expect(recovered).toHaveLength(0);
  }, 60_000);
});

describe.runIf(!SHOULD_RUN)('PR #495 Anvil 2000+ block recovery', () => {
  it('is skipped under SKIP_LIVE=1 or when anvil is unavailable', () => {
    expect(SHOULD_RUN).toBe(false);
  });
});
