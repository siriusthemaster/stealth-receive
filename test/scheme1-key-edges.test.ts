import test from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import {
  deriveStealthAddress,
  encodeMetaAddress,
  scanAnnouncement,
  spendPrivateKeyFrom,
  stealthAddressFromSpendAndShared,
} from "../src/index.ts";

const N = secp256k1.CURVE.n;
const hx = (b: Uint8Array) => "0x" + bytesToHex(b);
const word = (v: bigint) => "0x" + v.toString(16).padStart(64, "0");
const addressOfKey = (key: string) => hx(keccak_256(secp256k1.getPublicKey(hexToBytes(key.slice(2)), false).slice(1)).slice(12));

// Receiver keys built so that spendingKey + s_h = 0 mod n for one fixed ephemeral key. A sender cannot aim
// for this without the spending key (odds about 2^-256); the test builds it on purpose with throwaway keys.
function zeroKeyCase() {
  const pView = "0x" + "11".repeat(32);
  const pE = hexToBytes("22".repeat(32));
  const PView = hx(secp256k1.getPublicKey(hexToBytes("11".repeat(32)), true));
  const sh = keccak_256(secp256k1.getSharedSecret(pE, PView.slice(2), true));
  const pSpend = word((N - (BigInt(hx(sh)) % N)) % N);
  const PSpend = hx(secp256k1.getPublicKey(hexToBytes(pSpend.slice(2)), true));
  return { pView, pE, PView, sh, pSpend, PSpend, PE: hx(secp256k1.getPublicKey(pE, true)) };
}

test("scheme 1: spendPrivateKeyFrom never returns 0", () => {
  const z = zeroKeyCase();
  assert.throws(() => spendPrivateKeyFrom(z.pSpend, z.sh), /zero/);
});

test("scheme 1: the zero case is refused by the sender and the scanner with a clear error", () => {
  const z = zeroKeyCase();
  assert.throws(() => deriveStealthAddress(encodeMetaAddress(z.PSpend, z.PView), z.pE), /zero/);
  assert.throws(() => scanAnnouncement({ pView: z.pView, ephemeralPublicKey: z.PE, PSpend: z.PSpend }), /zero/);
});

test("scheme 1: an s_h at or above n is reduced mod n, so the address matches the key", () => {
  const pSpend = "0x" + "33".repeat(32);
  const PSpend = hx(secp256k1.getPublicKey(hexToBytes("33".repeat(32)), true));
  const big = word(N + 5n);
  const key = spendPrivateKeyFrom(pSpend, big);
  assert.equal(BigInt(key), BigInt(pSpend) + 5n);
  assert.equal(stealthAddressFromSpendAndShared(PSpend, big), stealthAddressFromSpendAndShared(PSpend, word(5n)));
  assert.equal(stealthAddressFromSpendAndShared(PSpend, big).toLowerCase(), addressOfKey(key));
});

test("scheme 1: an s_h of 0 mod n is refused", () => {
  const PSpend = hx(secp256k1.getPublicKey(hexToBytes("33".repeat(32)), true));
  assert.throws(() => stealthAddressFromSpendAndShared(PSpend, word(0n)), /zero/);
  assert.throws(() => stealthAddressFromSpendAndShared(PSpend, word(N)), /zero/);
});
