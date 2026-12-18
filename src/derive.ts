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
 * Sender: from a published meta-address, derive a fresh one-time stealth address
 * and the ERC-5564 announcement material (ephemeral pubkey + view tag).
 */
export function deriveStealthAddress(metaAddress: string, ephemeralPriv?: Uint8Array | string): DerivedPayment {
  const { PSpend, PView } = parseMetaAddress(metaAddress);
  const priv = ephemeralPriv
    ? (typeof ephemeralPriv === "string" ? parseHex(ephemeralPriv) : ephemeralPriv)
    : secp256k1.utils.randomPrivateKey();
  const P_e = toHex(secp256k1.getPublicKey(priv, true));
  const secret = sharedSecretCompressed(priv, pointFromHex(PView));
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
  if (spendScalar === 0n) throw new Error("stealth key would be zero");
  return "0x" + spendScalar.toString(16).padStart(64, "0");
}
