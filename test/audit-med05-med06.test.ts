import test from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "@noble/curves/secp256k1";
import {
  UnsupportedChainError,
  buildPayLink,
  deriveStealthAddress,
  generateStealthKeys,
  parseMetaAddress,
  parsePayLink,
  payLinkChain,
  spendPrivateKeyFrom,
  stealthAddressFromSpendAndShared,
} from "../src/index.ts";
import { generateRandomKeys, generateStealthAddress } from "../src/pq/index.ts";

const N = secp256k1.CURVE.n;

test("MED-05: payLinkChain / buildPayLink / parsePayLink reject unsupported chains instead of silent mainnet fallback", () => {
  const keys = generateStealthKeys();
  for (const bad of ["optimism", 10, "0xa", "base-sepolia", "polygon", "solana"]) {
    assert.throws(() => payLinkChain(bad), UnsupportedChainError);
    assert.throws(() => buildPayLink(keys.metaAddress, { chain: bad }), UnsupportedChainError);
    assert.throws(() => parsePayLink(`#m=st:eth:${keys.metaAddress}&c=${bad}`), UnsupportedChainError);
  }
});

test("MED-06: stealthPoint reduces scalar >= secp256k1.CURVE.n without throwing RangeError and matches spendPrivateKeyFrom", () => {
  const keys = generateStealthKeys();
  // Scalar = n + 5 (greater than curve order n, fits in 32 bytes)
  const overN = "0x" + (N + 5n).toString(16).padStart(64, "0");
  const mod5 = "0x" + (5n).toString(16).padStart(64, "0");

  const addrOver = stealthAddressFromSpendAndShared(keys.PSpend, overN);
  const addrMod = stealthAddressFromSpendAndShared(keys.PSpend, mod5);
  assert.equal(addrOver, addrMod);

  const privOver = spendPrivateKeyFrom(keys.pSpend, overN);
  const privMod = spendPrivateKeyFrom(keys.pSpend, mod5);
  assert.equal(privOver, privMod);
});

test("MED-06: stealthPoint and spendPrivateKeyFrom reject 0 mod n and additive-inverse zero spend key", () => {
  const keys = generateStealthKeys();
  const zero = "0x" + "00".repeat(32);
  const exactN = "0x" + N.toString(16).padStart(64, "0");

  assert.throws(() => stealthAddressFromSpendAndShared(keys.PSpend, zero), /reduced to 0 mod n/);
  assert.throws(() => stealthAddressFromSpendAndShared(keys.PSpend, exactN), /reduced to 0 mod n/);

  // Additive inverse: pSpend + s_h === 0 mod n
  const pSpendVal = BigInt(keys.pSpend);
  const inverseSh = "0x" + (N - pSpendVal).toString(16).padStart(64, "0");
  assert.throws(() => spendPrivateKeyFrom(keys.pSpend, inverseSh), /reduced to 0 mod n/);
  assert.throws(() => stealthAddressFromSpendAndShared(keys.PSpend, inverseSh), /point at infinity/);
});

test("MED-06 / PR #494: meta-address and receive-address derivation make 0 outbound calls and 0 storage/clipboard writes", () => {
  const violations: string[] = [];
  const g = globalThis as Record<string, unknown>;

  const saved = {
    fetch: g.fetch,
    localStorage: g.localStorage,
    sessionStorage: g.sessionStorage,
    indexedDB: g.indexedDB,
    WebSocket: g.WebSocket,
    navigator: g.navigator,
  };

  const guardStorage = (name: string) =>
    new Proxy(
      {},
      {
        get(_t, prop) {
          violations.push(`${name}.${String(prop)}`);
          return () => {
            violations.push(`${name}.${String(prop)}()`);
          };
        },
      },
    );

  g.fetch = (..._args: unknown[]) => {
    violations.push("fetch");
    throw new Error("Unexpected outbound fetch");
  };
  g.localStorage = guardStorage("localStorage");
  g.sessionStorage = guardStorage("sessionStorage");
  g.indexedDB = guardStorage("indexedDB");
  g.WebSocket = class {
    constructor() {
      violations.push("WebSocket");
      throw new Error("Unexpected WebSocket");
    }
  };
  const fakeClipboard = guardStorage("navigator.clipboard");
  try {
    Object.defineProperty(globalThis, "navigator", {
      value: { clipboard: fakeClipboard },
      configurable: true,
    });
  } catch {
    // Node may have non-writable navigator; clipboard check skipped only if unconfigurable
  }

  try {
    // Scheme 1 keygen, meta parsing, stealth derivation, paylink build/parse
    const keys = generateStealthKeys();
    const parsed = parseMetaAddress(keys.metaAddress);
    assert.equal(parsed.metaAddress, keys.metaAddress);
    const derived = deriveStealthAddress(keys.metaAddress);
    assert.ok(derived.stealthAddress.startsWith("0x"));
    const spendPriv = spendPrivateKeyFrom(keys.pSpend, derived.sharedHash);
    assert.ok(spendPriv.startsWith("0x"));
    const link = buildPayLink(keys.metaAddress, { amount: "0.1", chain: "base" });
    const parsedLink = parsePayLink(link);
    assert.equal(parsedLink.chain.key, "base");

    // Scheme 3 PQ hybrid keygen and stealth derivation
    const pqKeys = generateRandomKeys();
    const pqDerived = generateStealthAddress(pqKeys.metaAddress);
    assert.ok(typeof pqDerived.stealthAddress === "string" ? pqDerived.stealthAddress.startsWith("0x") : pqDerived.stealthAddress.length === 20);
  } finally {
    g.fetch = saved.fetch;
    g.localStorage = saved.localStorage;
    g.sessionStorage = saved.sessionStorage;
    g.indexedDB = saved.indexedDB;
    g.WebSocket = saved.WebSocket;
    try {
      Object.defineProperty(globalThis, "navigator", {
        value: saved.navigator,
        configurable: true,
      });
    } catch {
      // restore best-effort
    }
  }

  assert.deepEqual(violations, [], `Unexpected outbound/storage/clipboard calls: ${violations.join(", ")}`);
});
