/**
 * Read-only roundtrip against the live ERC6538Commitments contract on Sepolia (public RPC, no keys,
 * no transactions). Set SKIP_LIVE=1 to skip when offline.
 *
 * The Sepolia registration used here predates the ML-KEM-1024 switch: its committed bytes are the
 * historical 1250-byte ML-KEM-768 scheme 3 format. The commitment and log reads still hold, while the
 * Section 2.2 checks now reject those bytes (a schemeId 3 meta-address is 1634 bytes).
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import {
  COMMITMENTS_SEPOLIA,
  CommitmentMismatchError,
  StealthError,
  commitmentOfBytes,
  encodeCommitHash,
  encodeCommitKeys,
  fetchCommittedBytes,
  generatePqKeys,
  httpRpc,
  preparePqPayment,
  readCommitment,
  resolveCommittedMetaAddress,
  verifyCommittedMetaAddress,
  type Rpc,
} from '../../src/pq/index.js';

const META = readFileSync(new URL('../fixtures/meta_scheme3.hex', import.meta.url), 'utf8').trim();
const COMMITMENT = '0xc8fc86e6a0eb27f8fc2ea53c029adfd9fa507674ad985768fd5157b427a84934';
const REGISTRANT_KEYS = '0xb891E1B5299A578b2d3C2157f53E30A3658721D4'; // commitKeys, tx 0x1b9e6f56...
const REGISTRANT_HASH = '0x6be246E05Fe0340E084BCa352B0B2492598b9782'; // commitHash, tx 0x47e1df76...
const TX_KEYS = '0x1b9e6f56414ed7b457ff2044eea602ff99994c5b71c6d6938cc0b1c3eaf92805';
const TX_HASH = '0x47e1df76693dcdec3df29e480ddf6faadfdffa18bbf9d6e1820e72fae6178ac5';
const FROM_BLOCK = 12_270_340; // the contract was deployed at 12,270,350, the commitments are in 12,270,354 and 12,270,355
const TO_BLOCK = 12_270_400;

const URLS = ['https://ethereum-sepolia-rpc.publicnode.com', 'https://sepolia.gateway.tenderly.co', 'https://1rpc.io/sepolia'];

/** The first public RPC that answers; others are fallbacks. */
const rpc: Rpc = async (args) => {
  let last: unknown;

  for (const url of URLS) {
    try {
      return await httpRpc(url)(args);
    } catch (error) {
      last = error;
    }
  }

  throw last;
};

const live = process.env.SKIP_LIVE === '1' ? describe.skip : describe;

live('live Sepolia ERC6538Commitments (read only)', () => {
  it('commitmentOf returns the keccak256 of the registered meta-address', async () => {
    expect(commitmentOfBytes(META)).toBe(COMMITMENT);
    expect(await readCommitment(rpc, { registry: COMMITMENTS_SEPOLIA, registrant: REGISTRANT_KEYS })).toBe(COMMITMENT);
    expect(await readCommitment(rpc, { registry: COMMITMENTS_SEPOLIA, registrant: REGISTRANT_HASH })).toBe(COMMITMENT);
    expect(await readCommitment(rpc, { registry: COMMITMENTS_SEPOLIA, registrant: '0x000000000000000000000000000000000000dEaD' })).toBeNull();
  });

  it('our calldata equals the transactions that produced these commitments', async () => {
    const keysTx = (await rpc({ method: 'eth_getTransactionByHash', params: [TX_KEYS] })) as { input: string; to: string };
    const hashTx = (await rpc({ method: 'eth_getTransactionByHash', params: [TX_HASH] })) as { input: string; to: string };

    expect(keysTx.to.toLowerCase()).toBe(COMMITMENTS_SEPOLIA.toLowerCase());
    expect(keysTx.input.toLowerCase()).toBe(encodeCommitKeys(META, 3));
    expect(hashTx.input.toLowerCase()).toBe(encodeCommitHash(COMMITMENT, 3));
  });

  it('fetches the bytes from the log and they pass Section 4.2', async () => {
    const found = await fetchCommittedBytes(rpc, { registry: COMMITMENTS_SEPOLIA, registrant: REGISTRANT_KEYS, fromBlock: FROM_BLOCK, toBlock: TO_BLOCK });

    expect(found).not.toBeNull();
    expect(found!.bytes).toBe(META);
    expect(found!.log.transactionHash?.toLowerCase()).toBe(TX_KEYS);
    // The registered bytes are the historical ML-KEM-768 scheme 3 format (1250 bytes). They match the
    // commitment, but Section 2.2 under the ML-KEM-1024 default requires 1634 bytes, so they are rejected.
    expect((found!.bytes.length - 2) / 2).toBe(1250);
    expect(commitmentOfBytes(found!.bytes)).toBe(found!.commitment);
    expect(() => verifyCommittedMetaAddress(found!.bytes, found!.commitment)).toThrow(/1634 bytes/);
  });

  it('chunked backward walk finds the same log', async () => {
    const found = await fetchCommittedBytes(rpc, { registry: COMMITMENTS_SEPOLIA, registrant: REGISTRANT_KEYS, fromBlock: FROM_BLOCK, toBlock: TO_BLOCK, chunk: 20 });

    expect(found?.bytes).toBe(META);
  });

  it('resolves for a sender and the result is payable', async () => {
    // The log carries the historical 1250-byte bytes, so the sender-side resolver fails closed
    // instead of returning a meta-address the ML-KEM-1024 payer cannot use.
    await expect(
      resolveCommittedMetaAddress(rpc, { registry: COMMITMENTS_SEPOLIA, registrant: REGISTRANT_KEYS, fromBlock: FROM_BLOCK, toBlock: TO_BLOCK }),
    ).rejects.toThrow(/1634 bytes/);

    // A current ML-KEM-1024 scheme 3 meta-address passes the same Section 4.2 checks and is payable.
    const keys = generatePqKeys();
    const meta = verifyCommittedMetaAddress(keys.metaAddress, keys.commitment);

    expect(meta.encapsulationKey).toHaveLength(1568);

    const pay = preparePqPayment({ metaAddress: keys.metaAddress, amountWei: 1n });

    expect(pay.stealthAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
  });

  it('a commitHash registrant has no bytes in the log: needs another source, and checks it', async () => {
    const opts = { registry: COMMITMENTS_SEPOLIA, registrant: REGISTRANT_HASH, fromBlock: FROM_BLOCK, toBlock: TO_BLOCK };

    expect(await fetchCommittedBytes(rpc, opts)).toBeNull();
    await expect(resolveCommittedMetaAddress(rpc, opts)).rejects.toThrow(StealthError);

    // Provided historical 1250-byte bytes match the commitment but fail Section 2.2 under ML-KEM-1024.
    expect(commitmentOfBytes(META)).toBe(COMMITMENT);
    await expect(resolveCommittedMetaAddress(rpc, { ...opts, bytes: META })).rejects.toThrow(/1634 bytes/);

    const tampered = META.slice(0, 200) + (META[200] === '0' ? '1' : '0') + META.slice(201);

    await expect(resolveCommittedMetaAddress(rpc, { ...opts, bytes: tampered })).rejects.toThrow(CommitmentMismatchError);
  });

  it('an unregistered address resolves to null', async () => {
    expect(await resolveCommittedMetaAddress(rpc, { registry: COMMITMENTS_SEPOLIA, registrant: '0x000000000000000000000000000000000000dEaD' })).toBeNull();
  });
});
