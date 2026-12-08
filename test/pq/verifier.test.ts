import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { describe, expect, it } from 'vitest';

import { fromHex } from '../../src/pq/bytes.js';
import {
  DEFAULT_PQ_VERIFIER_FLAGS,
  defaultPrecompileCalldata,
  localPqVerifier,
  precompilePqVerifier,
  selectPqVerifier,
  type PqVerifyInput,
} from '../../src/pq/index.js';

const kp = ml_dsa44.keygen(new Uint8Array(32).fill(3));
const message = new TextEncoder().encode('ephemeral sweep 1');
const good: PqVerifyInput = { scheme: 'ML-DSA-44', publicKey: kp.publicKey, message, signature: ml_dsa44.sign(message, kp.secretKey) };
const bad: PqVerifyInput = { ...good, message: new TextEncoder().encode('ephemeral sweep 2') };
const ADDR = '0x0000000000000000000000000000000000000012';
const word = (v: number): string => '0x' + v.toString(16).padStart(64, '0');

function provider(answer: (data: string) => unknown, code = '0x') {
  const calls: string[] = [];

  return {
    calls,
    async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
      calls.push(method);
      if (method === 'eth_getCode') return code;
      const out = answer((params[0] as { data: string }).data);

      if (out instanceof Error) throw out;

      return out;
    },
  };
}

describe('PQ verifier abstraction (EIP-8288 / leanPCS ready)', () => {
  it('local path verifies ML-DSA-44 and SLH-DSA-SHA2-128s, false on bad input', async () => {
    expect(await localPqVerifier.verify(good)).toEqual({ valid: true, path: 'local' });
    expect((await localPqVerifier.verify(bad)).valid).toBe(false);
    expect((await localPqVerifier.verify({ ...good, signature: new Uint8Array(10) })).valid).toBe(false);

    const s = slh_dsa_sha2_128s.keygen(new Uint8Array(48).fill(5));
    const sig = slh_dsa_sha2_128s.sign(message, s.secretKey);

    expect((await localPqVerifier.verify({ scheme: 'SLH-DSA-SHA2-128s', publicKey: s.publicKey, message, signature: sig })).valid).toBe(true);
  }, 60_000);

  it('flag off by default: precompile never called, local answers', async () => {
    const p = provider(() => word(1));
    const v = precompilePqVerifier({ provider: p, address: ADDR, schemes: ['ML-DSA-44'] });

    expect(DEFAULT_PQ_VERIFIER_FLAGS.eip8288Precompile).toBe(false);
    expect(await v.verify(good)).toEqual({ valid: true, path: 'local', fallbackReason: 'flag-off' });
    expect(p.calls).toEqual([]);
    expect(selectPqVerifier({ precompile: { provider: p, address: ADDR, schemes: ['ML-DSA-44'] } })).toBe(localPqVerifier);
  });

  it('flag on: precompile answers, cross-checked against local', async () => {
    const p = provider((data) => word(data === defaultPrecompileCalldata(good) ? 1 : 0));
    const v = selectPqVerifier({ flags: { eip8288Precompile: true }, precompile: { provider: p, address: ADDR, schemes: ['ML-DSA-44'] } });

    expect(await v.verify(good)).toEqual({ valid: true, path: 'precompile' });
    expect(await v.verify(bad)).toEqual({ valid: false, path: 'precompile' });
  });

  it.each([
    ['revert', () => new Error('execution reverted'), 'call-failed'],
    ['empty output', () => '0x', 'bad-output'],
    ['two words', () => word(1) + '00'.repeat(32), 'bad-output'],
    ['word 2', () => word(2), 'bad-output'],
  ] as const)('falls back on %s', async (_, answer, reason) => {
    const v = precompilePqVerifier({ provider: provider(answer), address: ADDR, schemes: ['ML-DSA-44'] }, { flags: { eip8288Precompile: true } });

    expect(await v.verify(good)).toEqual({ valid: true, path: 'local', fallbackReason: reason });
  });

  it('falls back when a system verifier address has no code, or the scheme is not served', async () => {
    const system = '0x00000000000000000000000000000000000Ab0de';
    const v = precompilePqVerifier({ provider: provider(() => word(1)), address: system, schemes: ['ML-DSA-44'] }, { flags: { eip8288Precompile: true } });

    expect((await v.verify(good)).fallbackReason).toBe('no-code');

    const w = precompilePqVerifier({ provider: provider(() => word(1), '0x6000'), address: system, schemes: ['SLH-DSA-SHA2-128s'] }, { flags: { eip8288Precompile: true } });

    expect((await w.verify(good)).fallbackReason).toBe('unsupported-scheme');
  });

  it('a precompile that disagrees with the local check throws (cross-check on by default)', async () => {
    const lying = precompilePqVerifier({ provider: provider(() => word(1)), address: ADDR, schemes: ['ML-DSA-44'] }, { flags: { eip8288Precompile: true } });

    await expect(lying.verify(bad)).rejects.toThrow(/disagreement/);

    const trusting = precompilePqVerifier(
      { provider: provider(() => word(1)), address: ADDR, schemes: ['ML-DSA-44'] },
      { flags: { eip8288Precompile: true }, crossCheck: false },
    );

    expect((await trusting.verify(bad)).valid).toBe(true); // why cross-check stays on until the fork is final
  });

  it('placeholder calldata layout: scheme byte then abi.encode(bytes, bytes, bytes)', () => {
    const data = fromHex(defaultPrecompileCalldata(good));

    expect(data[0]).toBe(0xd1);
    expect(Number(new DataView(data.buffer, data.byteOffset + 1).getBigUint64(24))).toBe(96);
    expect((data.length - 1) % 32).toBe(0);
  });
});
