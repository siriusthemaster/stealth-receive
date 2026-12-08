/**
 * PQ signature verification behind one interface, ready for cheaper on-chain verification after the
 * EIP-8288 / leanPCS fork, with the current path as the fallback.
 *
 * Today every PQ check runs in JavaScript (`localPqVerifier`, noble). After the fork a precompile or a
 * system verifier contract may verify the same signatures for a fraction of the gas. Its address and
 * calldata layout are not final, so `precompilePqVerifier` takes both as parameters and nothing
 * here hard-codes a draft. The whole precompile path is behind the `eip8288Precompile` flag, off by
 * default: with the flag off the provider is never called.
 *
 * Fallback rules: the precompile answer is used only when the call succeeds and returns exactly one
 * ABI word equal to 0 or 1. No code at the address, a revert, a transport error or any other output
 * falls back to the local check. With `crossCheck` (default true while the fork is a draft) both run
 * and a disagreement throws, because one of the two verifiers is wrong.
 */
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';

import type { Eip1193Like } from '../poisoning.js';
import { toHex, type Hex } from './bytes.js';

/** Scheme identifiers as Post-Quantum Account Facts spells them (rule 4 of ERCs PR 2327). */
export type PqSignatureScheme = 'ML-DSA-44' | 'SLH-DSA-SHA2-128s';

export type PqVerifyInput = {
  scheme: PqSignatureScheme;
  publicKey: Uint8Array;
  message: Uint8Array;
  signature: Uint8Array;
};

export type PqVerifyResult = {
  valid: boolean;
  /** Which path answered: `local` (JavaScript, today) or `precompile` (after the fork). */
  path: 'local' | 'precompile';
  /** Why the precompile was not used, when it was not. */
  fallbackReason?: 'flag-off' | 'no-code' | 'call-failed' | 'bad-output' | 'unsupported-scheme';
};

export interface PqVerifier {
  readonly id: string;
  supports(scheme: PqSignatureScheme): boolean;
  verify(input: PqVerifyInput): Promise<PqVerifyResult>;
}

/** Feature flags. Off by default; turn on per call site, never globally from untrusted input. */
export type PqVerifierFlags = { eip8288Precompile: boolean };
export const DEFAULT_PQ_VERIFIER_FLAGS: Readonly<PqVerifierFlags> = Object.freeze({ eip8288Precompile: false });

const LOCAL: Record<PqSignatureScheme, (i: PqVerifyInput) => boolean> = {
  'ML-DSA-44': (i) => ml_dsa44.verify(i.signature, i.message, i.publicKey),
  'SLH-DSA-SHA2-128s': (i) => slh_dsa_sha2_128s.verify(i.signature, i.message, i.publicKey),
};

/** The current path: verify in JavaScript with noble. Never throws on a bad signature, returns false. */
export const localPqVerifier: PqVerifier = Object.freeze({
  id: 'local-noble',
  supports: (scheme: PqSignatureScheme) => scheme in LOCAL,
  async verify(input: PqVerifyInput): Promise<PqVerifyResult> {
    let valid = false;

    try {
      valid = LOCAL[input.scheme](input);
    } catch {
      valid = false;
    }

    return { valid, path: 'local' };
  },
});

export type PrecompileConfig = {
  provider: Eip1193Like;
  /** Precompile or system verifier address. No default: the fork has not fixed one. */
  address: string;
  /** Calldata for one check. Default: `abi.encode(bytes publicKey, bytes message, bytes signature)` with a 1-byte scheme prefix. */
  encode?: (input: PqVerifyInput) => Hex;
  /** Schemes the precompile verifies. */
  schemes: readonly PqSignatureScheme[];
  block?: string;
};

/** Placeholder bytes: 0xD1 is EIP-8051's ML-DSA type; SLH-DSA has no EIP-7932 type yet. Pass `encode` once the fork fixes a layout. */
const SCHEME_BYTE: Record<PqSignatureScheme, number> = { 'ML-DSA-44': 0xd1, 'SLH-DSA-SHA2-128s': 0x01 };

function abiBytes(b: Uint8Array): { tail: Uint8Array } {
  const padded = new Uint8Array(32 + Math.ceil(b.length / 32) * 32);

  new DataView(padded.buffer).setBigUint64(24, BigInt(b.length));
  padded.set(b, 32);

  return { tail: padded };
}

/** Placeholder layout until the fork fixes one: `scheme(1) || abi.encode(bytes pk, bytes msg, bytes sig)`. */
export function defaultPrecompileCalldata(input: PqVerifyInput): Hex {
  const parts = [input.publicKey, input.message, input.signature].map(abiBytes);
  const heads = new Uint8Array(96);
  let offset = 96;

  parts.forEach((p, i) => {
    new DataView(heads.buffer).setBigUint64(i * 32 + 24, BigInt(offset));
    offset += p.tail.length;
  });

  const out = new Uint8Array(1 + offset);

  out[0] = SCHEME_BYTE[input.scheme];
  out.set(heads, 1);

  let at = 97;

  for (const p of parts) {
    out.set(p.tail, at);
    at += p.tail.length;
  }

  return toHex(out);
}

/**
 * Verifier that asks the post-fork precompile first and falls back to `fallback` (default the local
 * path). Behind `flags.eip8288Precompile`.
 */
export function precompilePqVerifier(
  config: PrecompileConfig,
  options: { flags?: PqVerifierFlags; fallback?: PqVerifier; crossCheck?: boolean } = {},
): PqVerifier {
  const flags = options.flags ?? DEFAULT_PQ_VERIFIER_FLAGS;
  const fallback = options.fallback ?? localPqVerifier;
  const crossCheck = options.crossCheck ?? true;
  const encode = config.encode ?? defaultPrecompileCalldata;
  const block = config.block ?? 'latest';
  let hasCode: boolean | undefined;

  const viaFallback = async (input: PqVerifyInput, reason: PqVerifyResult['fallbackReason']): Promise<PqVerifyResult> => ({
    ...(await fallback.verify(input)),
    fallbackReason: reason,
  });

  return Object.freeze({
    id: `precompile:${config.address.toLowerCase()}`,
    supports: (scheme: PqSignatureScheme) => config.schemes.includes(scheme) || fallback.supports(scheme),
    async verify(input: PqVerifyInput): Promise<PqVerifyResult> {
      if (!flags.eip8288Precompile) return viaFallback(input, 'flag-off');
      if (!config.schemes.includes(input.scheme)) return viaFallback(input, 'unsupported-scheme');

      let raw: unknown;

      try {
        if (hasCode === undefined) {
          const code = await config.provider.request({ method: 'eth_getCode', params: [config.address, block] });

          // Precompiles have no code; a system contract does. Treat "0x" as absent unless the caller lists the scheme for a precompile address below 0x100.
          hasCode = (typeof code === 'string' && code !== '0x') || BigInt(config.address) < 0x100n;
        }

        if (!hasCode) return viaFallback(input, 'no-code');

        raw = await config.provider.request({ method: 'eth_call', params: [{ to: config.address, data: encode(input) }, block] });
      } catch {
        return viaFallback(input, 'call-failed');
      }

      if (typeof raw !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(raw)) return viaFallback(input, 'bad-output');

      const word = BigInt(raw);

      if (word > 1n) return viaFallback(input, 'bad-output');

      const valid = word === 1n;

      if (crossCheck) {
        const local = await fallback.verify(input);

        if (local.valid !== valid) {
          throw new Error(`PQ verifier disagreement: precompile ${config.address} says ${valid}, ${fallback.id} says ${local.valid}`);
        }
      }

      return { valid, path: 'precompile' };
    },
  });
}

/** The verifier a wallet should use: the precompile path only when the flag is on and a config is given. */
export function selectPqVerifier(opts: { flags?: PqVerifierFlags; precompile?: PrecompileConfig; crossCheck?: boolean } = {}): PqVerifier {
  const flags = opts.flags ?? DEFAULT_PQ_VERIFIER_FLAGS;

  if (!flags.eip8288Precompile || opts.precompile === undefined) return localPqVerifier;

  return precompilePqVerifier(opts.precompile, { flags, crossCheck: opts.crossCheck });
}

