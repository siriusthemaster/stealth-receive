import test from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex } from "@noble/hashes/utils";
import { deriveStealthAddress, encodeAnnounce, encodeMetaAddress, preparePayment } from "../src/index.ts";

// Scheme 1 announcements carry a 33-byte compressed ephemeral key. The batch scanner only reads that form,
// so a sender that wrote the 65-byte form would send payments its own receivers never find.
const hx = (b: Uint8Array) => `0x${bytesToHex(b)}`;
const meta = encodeMetaAddress(
  hx(secp256k1.getPublicKey(secp256k1.utils.randomPrivateKey(), true)),
  hx(secp256k1.getPublicKey(secp256k1.utils.randomPrivateKey(), true)),
);
const COMPRESSED = /^0x0[23][0-9a-f]{64}$/;

test("deriveStealthAddress always gives a 33-byte compressed ephemeral key", () => {
  for (let i = 0; i < 200; i++) {
    const d = deriveStealthAddress(meta);
    assert.match(d.ephemeralPublicKey, COMPRESSED);
    assert.equal(d.announcement.ephemeralPublicKey, d.ephemeralPublicKey);
  }
});

test("preparePayment announces exactly 33 bytes of ephemeral key", () => {
  const p = preparePayment({ metaAddress: meta, amountWei: 10n ** 15n });
  const args = p.announceTx.data.slice(10);
  const word = (i: number) => BigInt(`0x${args.slice(i * 64, i * 64 + 64)}`);
  const at = Number(word(2)) * 2;
  assert.equal(BigInt(`0x${args.slice(at, at + 64)}`), 33n);
  assert.equal(`0x${args.slice(at + 64, at + 64 + 66)}`, p.ephemeralPublicKey);
  assert.match(p.ephemeralPublicKey, COMPRESSED);
});

test("encodeAnnounce refuses the 65-byte uncompressed form of the same key", () => {
  const priv = secp256k1.utils.randomPrivateKey();
  const d = deriveStealthAddress(meta, priv);
  const uncompressed = hx(secp256k1.getPublicKey(priv, false));
  assert.throws(
    () => encodeAnnounce({ stealthAddress: d.stealthAddress, ephemeralPublicKey: uncompressed, metadata: d.viewTag }),
    /bad announce args/,
  );
  assert.doesNotThrow(() => encodeAnnounce({ stealthAddress: d.stealthAddress, ephemeralPublicKey: d.ephemeralPublicKey, metadata: d.viewTag }));
});
