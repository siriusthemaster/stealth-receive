import { keccak_256 } from '@noble/hashes/sha3';

import { parseDelegation, type Eip1193Like } from '../poisoning.js';
import { bytesToBigInt, fromHex, toHex, utf8ToBytes, type Hex } from './bytes.js';
import { StealthError } from './errors.js';

/** EIP-55 checksum of a 20-byte address. */
function checksumAddress(bytes: Uint8Array): Hex {
  const hex = toHex(bytes).slice(2);
  const hash = toHex(keccak_256(utf8ToBytes(hex))).slice(2);
  let out = '0x';

  for (let i = 0; i < 40; i++) out += parseInt(hash[i]!, 16) >= 8 ? hex[i]!.toUpperCase() : hex[i];

  return out as Hex;
}

/**
 * Reader side of the Post-Quantum Account Facts ERC (ethereum/ERCs PR 2327, draft by soli0x): does
 * an account really need a post-quantum signature to move its funds? Same code as erc8441-ts
 * `src/account-facts.ts` (branch feat/pq-account-facts). Runs the ERC's tracker
 * procedure over `eth_getCode` and `eth_call` at one block. Reads only, never signs or sends.
 */

const sel = (signature: string): Uint8Array => keccak_256(utf8ToBytes(signature)).slice(0, 4);

export const PQ_ACCOUNT_FUNCTIONS: readonly string[] = Object.freeze([
  'pqScheme()',
  'pqKeyCommitment()',
  'pqKeyIndex()',
  'classicalAuthorities()',
  'classicalCosigners()',
  'upgradeAuthorities()',
]);

/** ERC-165 id of `IPostQuantumAccount`: the XOR of its six selectors. */
export const PQ_ACCOUNT_INTERFACE_ID: Hex = toHex(
  PQ_ACCOUNT_FUNCTIONS.map(sel).reduce((acc, s) => acc.map((b, i) => b ^ s[i]!), new Uint8Array(4)),
);
const ERC165_ID = '0x01ffc9a7';

/** The ERC's labels, in the order of its tracker procedure. */
export type PqAccountLabel = 'classical' | 'not-stated' | 'upgradeable-by-others' | 'hybrid' | 'post-quantum-only';

export type PqAccountFacts = {
  pqScheme: string;
  pqKeyCommitment: Hex;
  pqKeyIndex: bigint;
  classicalAuthorities: Hex[];
  classicalCosigners: Hex[];
  upgradeAuthorities: Hex[];
};

export type PqAccountReport = {
  account: Hex;
  block: string;
  label: PqAccountLabel;
  /** The tracker step that decided the label (1 to 6). */
  step: 1 | 2 | 3 | 4 | 5 | 6;
  /** One line a wallet or explorer can show. */
  reason: string;
  /** `0xef0100 || delegate`: the EIP-7702 delegate, or null. */
  delegate: Hex | null;
  /** The account has no code at all: a plain EOA. */
  plainEoa: boolean;
  /** keccak256 of the runtime code (of the delegate for a 7702 account). */
  codeHash: Hex | null;
  /** The code hash is on the caller's list of reviewed implementations. The ERC requires saying so when it is not. */
  reviewed: boolean;
  /** What the account (or its delegate) states, when it answers. Claims made by code, not verified facts. */
  facts: PqAccountFacts | null;
  /** Addresses named by step 3 or 4, the keys that break a post-quantum label. */
  breakingAddresses: Hex[];
  /** True only for `post-quantum-only` on reviewed code: spending needs a post-quantum signature. */
  spendingPostQuantum: boolean;
};

export type ReadPqAccountOptions = {
  /** Block tag or number. Default `latest`. The ERC labels an account at a stated block. */
  block?: string;
  /** keccak256 code hashes of implementations the caller has reviewed. */
  reviewedCodeHashes?: readonly string[];
};

// ------------------------------------------------------------------ ABI decoding

function word(data: Uint8Array, at: number): bigint {
  if (at + 32 > data.length) {
    throw new StealthError('invalid-abi', 'return data too short');
  }

  return bytesToBigInt(data.slice(at, at + 32));
}

function decodeAddressArray(data: Uint8Array): Hex[] {
  const offset = Number(word(data, 0));
  const length = Number(word(data, offset));

  if (length > 256) {
    throw new StealthError('invalid-abi', 'address list longer than 256');
  }

  const out: Hex[] = [];

  for (let i = 0; i < length; i++) {
    const value = word(data, offset + 32 + i * 32);

    if (value >> 160n !== 0n) {
      throw new StealthError('invalid-abi', 'address word has dirty high bits');
    }

    out.push(checksumAddress(data.slice(offset + 32 + i * 32 + 12, offset + 64 + i * 32)));
  }

  return out;
}

function decodeString(data: Uint8Array): string {
  const offset = Number(word(data, 0));
  const length = Number(word(data, offset));

  if (offset + 32 + length > data.length || length > 255) {
    throw new StealthError('invalid-abi', 'string runs past the return data or is longer than 255 bytes');
  }

  return new TextDecoder('utf-8', { fatal: true }).decode(data.slice(offset + 32, offset + 32 + length));
}

function decodeBool(data: Uint8Array): boolean {
  if (data.length < 32) {
    return false;
  }

  return word(data, 0) === 1n;
}

// ------------------------------------------------------------------ the procedure

/** The tracker procedure over code and facts already read. Pure, no RPC. */
export function labelPqAccount(
  account: string,
  code: string,
  facts: PqAccountFacts | null,
  options: { block?: string; codeHash?: Hex | null; reviewed?: boolean } = {},
): PqAccountReport {
  const accountHex = checksumAddress(fromHex(account));
  const delegate = parseDelegation(code);
  const plainEoa = code === '0x' || code === '';
  const base = {
    account: accountHex,
    block: options.block ?? 'latest',
    delegate: delegate === null ? null : checksumAddress(fromHex(delegate)),
    plainEoa,
    codeHash: options.codeHash ?? null,
    reviewed: options.reviewed ?? false,
    facts,
  };
  const done = (label: PqAccountLabel, step: PqAccountReport['step'], reason: string, breaking: Hex[] = []): PqAccountReport => ({
    ...base,
    label,
    step,
    reason: label === 'post-quantum-only' && !base.reviewed ? `${reason} (claims of unreviewed code, not verified)` : reason,
    breakingAddresses: breaking,
    spendingPostQuantum: label === 'post-quantum-only' && base.reviewed,
  });

  if (delegate !== null) {
    return done('classical', 1, 'EIP-7702 delegated EOA: its secp256k1 key can always send directly or re-delegate', [accountHex]);
  }

  if (facts === null) {
    return done(
      'not-stated',
      2,
      plainEoa ? 'plain EOA: controlled by its secp256k1 key, states no post-quantum facts' : 'account does not implement IPostQuantumAccount',
    );
  }

  if (facts.classicalAuthorities.length > 0) {
    return done('classical', 3, 'an ECDSA key alone can move the funds', facts.classicalAuthorities);
  }

  const others = facts.upgradeAuthorities.filter((a) => a.toLowerCase() !== accountHex.toLowerCase());

  if (others.length > 0) {
    return done('upgradeable-by-others', 4, `code or validation can be changed by ${others.join(', ')}`, others);
  }

  if (facts.classicalCosigners.length > 0) {
    return done('hybrid', 5, 'needs an ECDSA and a post-quantum signature together; ECDSA footprint stays on chain');
  }

  return done('post-quantum-only', 6, `post-quantum only (${facts.pqScheme || 'scheme not named'})`);
}

/**
 * Reads code, ERC-165 and the six facts at one block over an EIP-1193 provider, then labels the
 * account. For a 7702 account the facts are read from the account (they run as its delegate) and
 * reported, but step 1 decides the label from the code alone, as the ERC requires.
 */
export async function readPqAccountFacts(provider: Eip1193Like, account: string, options: ReadPqAccountOptions = {}): Promise<PqAccountReport> {
  const block = options.block ?? 'latest';
  const code = String((await provider.request({ method: 'eth_getCode', params: [account, block] })) ?? '0x').toLowerCase();
  const delegate = parseDelegation(code);
  let implCode = code;

  if (delegate !== null) {
    implCode = String((await provider.request({ method: 'eth_getCode', params: [delegate, block] })) ?? '0x').toLowerCase();
  }

  const codeHash = implCode === '0x' ? null : toHex(keccak_256(fromHex(implCode)));
  const reviewed = codeHash !== null && (options.reviewedCodeHashes ?? []).some((h) => h.toLowerCase() === codeHash.toLowerCase());
  const call = async (data: Uint8Array): Promise<Uint8Array | null> => {
    try {
      const out = await provider.request({ method: 'eth_call', params: [{ to: account, data: toHex(data) }, block] });

      return typeof out === 'string' ? fromHex(out) : null;
    } catch {
      return null;
    }
  };
  const supports = async (id: string): Promise<boolean> => {
    const out = await call(new Uint8Array([...sel('supportsInterface(bytes4)'), ...fromHex(id), ...new Uint8Array(28)]));

    return out !== null && decodeBool(out);
  };

  let facts: PqAccountFacts | null = null;

  if (code !== '0x' && (await supports(ERC165_ID)) && !(await supports('0xffffffff')) && (await supports(PQ_ACCOUNT_INTERFACE_ID))) {
    const [scheme, commitment, index, authorities, cosigners, upgraders] = await Promise.all(PQ_ACCOUNT_FUNCTIONS.map((f) => call(sel(f))));

    if (scheme && commitment && index && authorities && cosigners && upgraders) {
      try {
        facts = {
          pqScheme: decodeString(scheme),
          pqKeyCommitment: toHex(commitment.slice(0, 32)),
          pqKeyIndex: word(index, 0),
          classicalAuthorities: decodeAddressArray(authorities),
          classicalCosigners: decodeAddressArray(cosigners),
          upgradeAuthorities: decodeAddressArray(upgraders),
        };
      } catch {
        facts = null; // malformed answers count as not stated
      }
    }
  }

  return labelPqAccount(account, code, facts, { block, codeHash, reviewed });
}
