import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex } from "@noble/hashes/utils";
import { checksumAddress, keccak256, parseHex, strip0x, toHex } from "./hex.js";

const G = secp256k1.ProjectivePoint.BASE;

export type StealthKeys = {
  pSpend: string;
  pView: string;
  PSpend: string;
  PView: string;
  metaAddress: string;
};

export type ParsedMeta = { PSpend: string; PView: string; metaAddress: string };

export function pointFromHex(pubHex: string) {
  return secp256k1.ProjectivePoint.fromHex(strip0x(pubHex));
}

export function publicKeyToAddress(point: { toRawBytes: (compress: boolean) => Uint8Array }): string {
  const uncompressed = point.toRawBytes(false);
  const hash = keccak256(uncompressed.slice(1));
  return checksumAddress("0x" + bytesToHex(hash.slice(12)));
}

export function encodeMetaAddress(PSpend: string, PView: string): string {
  const a = strip0x(PSpend).toLowerCase();
  const b = strip0x(PView).toLowerCase();
  if (a.length !== 66 || b.length !== 66) throw new Error("public keys must be compressed (33 bytes)");
  return `0x${a}${b}`;
}

/** Accepts 0x + 132 hex, raw 132 hex, or the st:eth: URI used on eph.money. */
export function parseMetaAddress(meta: string): ParsedMeta {
  const raw = strip0x(String(meta || "").trim().replace(/^st:eth:/i, ""));
  if (!/^[0-9a-fA-F]{132}$/.test(raw)) {
    throw new Error("Meta-address must be two compressed secp256k1 public keys (66 bytes / 132 hex chars).");
  }
  const lower = raw.toLowerCase();
  const PSpend = "0x" + lower.slice(0, 66);
  const PView = "0x" + lower.slice(66);
  pointFromHex(PSpend);
  pointFromHex(PView);
  return { PSpend, PView, metaAddress: "0x" + lower };
}

export function normalizeMeta(meta: string): string {
  return parseMetaAddress(meta).metaAddress;
}

export function metaUri(meta: string): string {
  return "st:eth:" + normalizeMeta(meta);
}

function randomPriv(): Uint8Array {
  return secp256k1.utils.randomPrivateKey();
}

export function generateKeypair(): { priv: string; pub: string } {
  const priv = randomPriv();
  const pub = secp256k1.getPublicKey(priv, true);
  return { priv: toHex(priv), pub: toHex(pub) };
}

/** Recipient: create a fresh spend + view keypair and the ERC-6538 scheme-1 meta-address. */
export function generateStealthKeys(): StealthKeys {
  const spend = generateKeypair();
  const view = generateKeypair();
  return {
    pSpend: spend.priv,
    pView: view.priv,
    PSpend: spend.pub,
    PView: view.pub,
    metaAddress: encodeMetaAddress(spend.pub, view.pub),
  };
}

export function sharedSecretCompressed(privBytes: Uint8Array | string, pubPoint: ReturnType<typeof pointFromHex>): Uint8Array {
  const priv = typeof privBytes === "string" ? parseHex(privBytes) : privBytes;
  return secp256k1.getSharedSecret(priv, pubPoint.toRawBytes(true), true);
}

export function hashSharedSecret(secretBytes: Uint8Array): Uint8Array {
  return keccak256(secretBytes);
}

export function viewTagFromSharedHash(s_h: Uint8Array | string): number {
  const bytes = typeof s_h === "string" ? parseHex(s_h) : s_h;
  return bytes[0]!;
}

export function stealthPoint(PSpend: string, s_h: Uint8Array | string) {
  const spend = pointFromHex(PSpend);
  const scalar = typeof s_h === "string" ? parseHex(s_h) : s_h;
  // Reduce mod n, as spendPrivateKeyFrom does, so the address always belongs to the derived key.
  const s = BigInt("0x" + bytesToHex(scalar)) % secp256k1.CURVE.n;
  if (s === 0n) throw new Error("stealth offset is zero mod n");
  const P = spend.add(G.multiply(s));
  // P = 0 is the same event as a zero stealth key (odds about 2^-256 for an honest shared secret).
  if (P.equals(secp256k1.ProjectivePoint.ZERO)) throw new Error("stealth key would be zero");
  return P;
}

export function stealthAddressFromSpendAndShared(PSpend: string, s_h: Uint8Array | string): string {
  return publicKeyToAddress(stealthPoint(PSpend, s_h));
}
