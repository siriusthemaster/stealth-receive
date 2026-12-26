import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex } from "@noble/hashes/utils";
import { HONESTY } from "./constants.js";
import { parseHex, toHex } from "./hex.js";
import {
  hashSharedSecret,
  parseMetaAddress,
  pointFromHex,
  sharedSecretCompressed,
  stealthAddressFromSpendAndShared,
  viewTagFromSharedHash,
} from "./meta.js";

export type DerivedPayment = {
  stealthAddress: string;
  ephemeralPublicKey: string;
  ephemeralPrivateKey: string;
  sharedHash: string;
  viewTag: string;
  PSpend: string;
  PView: string;
  announcement: { schemeId: 1; ephemeralPublicKey: string; viewTag: string };
  honesty: string;
};

/**
 * Thrown when `deriveStealthAddress` (and so `preparePayment` and `prepareTokenPayment`) is given a
 * meta-address that is not two valid compressed secp256k1 public keys: wrong length, not hex, or a
 * spend or view key that is not a point on the curve. Meta-addresses can come from the permissionless
 * ERC-6538 Registry or a pay link, so a sender should expect this and refuse the payment.
 * The original message is kept after the `malformed meta-address: ` prefix, and the original error
 * is the `cause`.
 */
export class MalformedMetaAddressError extends Error {
  readonly reason = "malformed meta-address";
  constructor(detail: string, cause?: unknown) {
    super(`malformed meta-address: ${detail}`);
    this.name = "MalformedMetaAddressError";
    if (cause !== undefined) (this as { cause?: unknown }).cause = cause;
  }
}

/**
 * Sender: from a published meta-address, derive a fresh one-time stealth address
 * and the ERC-5564 announcement material (ephemeral pubkey + view tag).
 *
 * @throws {MalformedMetaAddressError} when the meta-address is not two valid compressed secp256k1
 *   public keys. Nothing is derived in that case.
 */
export function deriveStealthAddress(metaAddress: string, ephemeralPriv?: Uint8Array | string): DerivedPayment {
  let PSpend: string;
  let PView: string;
  let viewPoint: ReturnType<typeof pointFromHex>;
  try {
    ({ PSpend, PView } = parseMetaAddress(metaAddress));
    viewPoint = pointFromHex(PView);
  } catch (e) {
    throw new MalformedMetaAddressError(e instanceof Error ? e.message : String(e), e);
  }
  const priv = ephemeralPriv
    ? (typeof ephemeralPriv === "string" ? parseHex(ephemeralPriv) : ephemeralPriv)
    : secp256k1.utils.randomPrivateKey();
  const P_e = toHex(secp256k1.getPublicKey(priv, true));
  const secret = sharedSecretCompressed(priv, viewPoint);
  const s_h = hashSharedSecret(secret);
  const viewTag = viewTagFromSharedHash(s_h);
  const address = stealthAddressFromSpendAndShared(PSpend, s_h);
  const tagHex = `0x${viewTag.toString(16).padStart(2, "0")}`;
  return {
    stealthAddress: address,
    ephemeralPublicKey: P_e,
    ephemeralPrivateKey: toHex(priv),
    sharedHash: toHex(s_h),
    viewTag: tagHex,
    PSpend,
    PView,
    announcement: { schemeId: 1, ephemeralPublicKey: P_e, viewTag: tagHex },
    honesty: HONESTY,
  };
}

export function spendPrivateKeyFrom(pSpend: string, s_h: Uint8Array | string): string {
  const ps = typeof pSpend === "string" ? parseHex(pSpend) : pSpend;
  const sh = typeof s_h === "string" ? parseHex(s_h) : s_h;
  const spendScalar = (BigInt("0x" + bytesToHex(ps)) + BigInt("0x" + bytesToHex(sh))) % secp256k1.CURVE.n;
  if (spendScalar === 0n) {
    throw new Error("Invalid stealth spend private key: scalar reduced to 0 mod n");
  }
  return "0x" + spendScalar.toString(16).padStart(64, "0");
}
