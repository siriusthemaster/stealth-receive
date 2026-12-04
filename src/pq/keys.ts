import { randomBytes } from '@noble/hashes/utils';

import { assertLength, bytesEqual, concatBytes } from './bytes.js';
import { SCALAR_LENGTH } from './constants.js';
import { isValidScalar, publicKeyOf } from './curve.js';
import { StealthError } from './errors.js';
import { encodeMetaAddress } from './meta.js';
import { SCHEME_3, type HybridSuite } from './suite.js';

export type KeyGenOutput = {
  /** `spending_pk || viewing_pk_ec || ek`, 1250 bytes. Published through ERC-6538. */
  metaAddress: Uint8Array;
  /** `spending_sk`, 32 bytes. Never leaves the owner. */
  masterKey: Uint8Array;
  /** `viewing_ec || d || z`, 96 bytes. May be delegated to a scanning service. */
  trackingKey: Uint8Array;
};

/**
 * ERC-8441 section 2.1 key generation from a 128-byte seed
 * `spending_seed(32) || viewing_ec_seed(32) || d(32) || z(32)`. Deterministic. Throws on a seed of
 * another length, an invalid spending or viewing scalar, or a spending seed equal to the viewing
 * seed, `d` or `z`.
 */
export function generateKeys(seed: Uint8Array, suite: HybridSuite = SCHEME_3): KeyGenOutput {
  assertLength(seed, suite.keygenSeedLength, 'keygen seed');

  const spendingSeed = seed.slice(0, SCALAR_LENGTH);
  const viewingSeed = seed.slice(SCALAR_LENGTH, 2 * SCALAR_LENGTH);
  const kemSeed = seed.slice(2 * SCALAR_LENGTH);

  if (!isValidScalar(spendingSeed) || !isValidScalar(viewingSeed)) {
    throw new StealthError('invalid-scalar', 'spending_seed and viewing_ec_seed must be valid scalars');
  }

  // For ML-KEM the KEM seed is `d || z`. Other backends are split into 32-byte chunks the same way.
  const kemParts: Uint8Array[] = [];

  for (let at = 0; at < kemSeed.length; at += SCALAR_LENGTH) {
    kemParts.push(kemSeed.slice(at, at + SCALAR_LENGTH));
  }

  if ([viewingSeed, ...kemParts].some((other) => bytesEqual(spendingSeed, other))) {
    throw new StealthError('invalid-key', 'spending_seed must differ from viewing_ec_seed, d and z');
  }

  const { ek } = suite.kem.keygen(kemSeed);

  return {
    metaAddress: encodeMetaAddress({
      spendingPublicKey: publicKeyOf(spendingSeed),
      viewingPublicKey: publicKeyOf(viewingSeed),
      encapsulationKey: ek,
    }, suite),
    masterKey: spendingSeed,
    trackingKey: concatBytes(viewingSeed, kemSeed),
  };
}

/** Fresh keys from the platform CSPRNG. */
export function generateRandomKeys(suite: HybridSuite = SCHEME_3): { seed: Uint8Array } & KeyGenOutput {
  for (;;) {
    const seed = randomBytes(suite.keygenSeedLength);

    try {
      return { seed, ...generateKeys(seed, suite) };
    } catch (error) {
      // A random seed fails with probability about 2^-127. Draw again rather than surface it.
      if (!(error instanceof StealthError)) {
        throw error;
      }
    }
  }
}
