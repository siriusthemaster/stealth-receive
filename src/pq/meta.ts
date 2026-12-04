import { assertLength, concatBytes, fromHex, toHex } from './bytes.js';
import { POINT_LENGTH } from './constants.js';
import { requireCompressedPoint } from './curve.js';
import { StealthError } from './errors.js';
import { assertEncapsulationKey } from './kem.js';
import { SCHEME_3, type HybridSuite } from './suite.js';

export type MetaAddress = {
  /** `spending_pk`, 33 bytes compressed. */
  spendingPublicKey: Uint8Array;
  /** `viewing_pk_ec`, 33 bytes compressed. */
  viewingPublicKey: Uint8Array;
  /** `ek`, 1184 bytes under schemeId 3. */
  encapsulationKey: Uint8Array;
};

/** `meta = spending_pk(33) || viewing_pk_ec(33) || ek(1184)`, 1250 bytes (ERC-8441 section 2.2). */
export function encodeMetaAddress(meta: MetaAddress, suite: HybridSuite = SCHEME_3): Uint8Array {
  assertLength(meta.spendingPublicKey, POINT_LENGTH, 'spending public key');
  assertLength(meta.viewingPublicKey, POINT_LENGTH, 'viewing public key');
  assertLength(meta.encapsulationKey, suite.kem.encapsulationKeyLength, 'encapsulation key');

  return concatBytes(meta.spendingPublicKey, meta.viewingPublicKey, meta.encapsulationKey);
}

/**
 * Decode and validate a meta-address. Rejects any length other than 1250, a point that is not a
 * compressed secp256k1 point, and an `ek` that fails the FIPS 203 encapsulation key check.
 */
export function decodeMetaAddress(bytes: Uint8Array, suite: HybridSuite = SCHEME_3): MetaAddress {
  if (!(bytes instanceof Uint8Array) || bytes.length !== suite.metaAddressLength) {
    throw new StealthError('invalid-meta-address', `a schemeId ${suite.schemeId} meta-address is ${suite.metaAddressLength} bytes`);
  }

  const spendingPublicKey = bytes.slice(0, POINT_LENGTH);
  const viewingPublicKey = bytes.slice(POINT_LENGTH, 2 * POINT_LENGTH);
  const encapsulationKey = bytes.slice(2 * POINT_LENGTH);

  requireCompressedPoint(spendingPublicKey, 'spending public key');
  requireCompressedPoint(viewingPublicKey, 'viewing public key');
  assertEncapsulationKey(encapsulationKey, suite.kem);

  return { spendingPublicKey, viewingPublicKey, encapsulationKey };
}

/** ERC-5564 text form: `st:<chain>:0x` followed by the 2500 hex digits. */
export function metaAddressToUri(meta: MetaAddress, chain: string = 'eth', suite: HybridSuite = SCHEME_3): string {
  return `st:${chain}:${toHex(encodeMetaAddress(meta, suite))}`;
}

/**
 * Parse `st:<chain>:0x<2500 hex>` or bare hex. Length tells schemeId 3 apart from schemeId 1, so a
 * 66-byte schemeId 1 meta-address is rejected here, never read as two keys.
 */
export function parseMetaAddressUri(value: string, suite: HybridSuite = SCHEME_3): MetaAddress {
  const body: string = value.trim().replace(/^st:[a-z0-9-]+:/i, '');

  return decodeMetaAddress(fromHex(body), suite);
}
