import { sha256 } from '@noble/hashes/sha2';
import { hkdf } from '@noble/hashes/hkdf';

import { assertLength, bigIntToBytes, concatBytes, utf8ToBytes } from './bytes.js';
import { SCALAR_LENGTH } from './constants.js';
import { StealthError } from './errors.js';
import { generateKeys, type KeyGenOutput } from './keys.js';
import { SCHEME_3, type HybridSuite } from './suite.js';

/** Not from ERC-8441. This is the keygen-seed derivation of the namnc reference and `kohaku-stealth`. */
const DS_KEYGEN = 'pq-stealth/keygen/v1';

export { SCHEME_NAME } from './suite.js';
const MAX_ATTEMPTS = 1024;

/**
 * `HKDF-SHA256(ikm = master, salt = absent, info = DS || u64be(schemeId) || u64be(|name|) || name ||
 * u64be(j), L = length)`. Absent salt means HashLen zero bytes (RFC 5869). The result is a 128-byte
 * keygen seed for `length` 128. Wire-compatible with `pqsa_core::keygen_seed`, so a wallet that
 * derives with this function and one that uses `kohaku-stealth` get the same keys.
 */
export function deriveKeygenSeed(
  master: Uint8Array,
  schemeId: number,
  schemeName: string,
  index: number,
  length: number,
): Uint8Array {
  assertLength(master, SCALAR_LENGTH, 'keygen master');

  if (length < 1 || length > 255 * 32) {
    throw new StealthError('invalid-length', 'length must be 1 to 8160 bytes');
  }

  const name = utf8ToBytes(schemeName);
  const info = concatBytes(
    utf8ToBytes(DS_KEYGEN),
    bigIntToBytes(BigInt(schemeId), 8),
    bigIntToBytes(BigInt(name.length), 8),
    name,
    bigIntToBytes(BigInt(index), 8),
  );

  return hkdf(sha256, master, undefined, info, length);
}

/**
 * Derive schemeId 3 keys from a 32-byte master, starting at `startIndex`. A seed that keygen
 * rejects (probability about 2^-127) advances the index. Persist `keygenIndex` with the wallet.
 */
export function deriveKeys(
  master: Uint8Array,
  startIndex: number = 0,
  suite: HybridSuite = SCHEME_3,
): KeyGenOutput & { keygenIndex: number } {
  for (let keygenIndex = startIndex; keygenIndex < startIndex + MAX_ATTEMPTS; keygenIndex++) {
    const seed = deriveKeygenSeed(master, suite.schemeId, suite.name, keygenIndex, suite.keygenSeedLength);

    try {
      return { ...generateKeys(seed, suite), keygenIndex };
    } catch (error) {
      if (!(error instanceof StealthError)) {
        throw error;
      }
    }
  }

  throw new StealthError('invalid-key', 'no valid keygen seed in 1024 attempts');
}
