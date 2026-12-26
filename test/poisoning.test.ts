import test from "node:test";
import assert from "node:assert/strict";
import {
  KNOWN_POISONING_DELEGATES,
  POISONING_WARNING,
  checkRecipientPoisoning,
  classifyRecipientCode,
  getCodeFromProvider,
  parseDelegation,
} from "../src/index.ts";

const R = "0x1111111111111111111111111111111111111111";

test("poisoning list has the two delegates from the Magicians report", () => {
  assert.deepEqual(KNOWN_POISONING_DELEGATES.map((a) => a.toLowerCase()), [
    "0x7bafbc8c81159fddf5e1b825d7ba88de0007e40a",
    "0x0bcbff74764ca86325f0a3acfc3ded47f2e7f9be",
  ]);
});

test("parseDelegation reads 0xef0100 || delegate and nothing else", () => {
  assert.equal(parseDelegation("0x"), null);
  assert.equal(parseDelegation("0xef01007bafbc8c81159fddf5e1b825d7ba88de0007e40a"), "0x7bafbc8c81159fddf5e1b825d7ba88de0007e40a");
  assert.equal(parseDelegation("0xef01017bafbc8c81159fddf5e1b825d7ba88de0007e40a"), null);
  assert.equal(parseDelegation("0x6080604052"), null);
});

test("eth_getCode on a delegated look-alike warns, an unlisted delegate does not", async () => {
  const listed = getCodeFromProvider({ request: async () => "0xEF01000BCBFF74764CA86325F0A3ACFC3DED47F2E7F9BE" });
  const r = await checkRecipientPoisoning(R, listed);
  assert.equal(r.knownPoisoning, true);
  assert.equal(r.warning, POISONING_WARNING);
  const other = classifyRecipientCode(R, "0xef010063c0c19a282a1b52b07dd5a65b58948a07dae32b");
  assert.equal(other.delegate, "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b");
  assert.equal(other.knownPoisoning, false);
  assert.equal(other.warning, null);
});

test("a getCode answer that is not hex throws instead of passing as an account without code", async () => {
  for (const bad of [null, undefined, "", "0xef0", "not hex", {}]) {
    await assert.rejects(checkRecipientPoisoning(R, getCodeFromProvider({ request: async () => bad })), /eth_getCode returned no code/);
  }
  const eoa = await checkRecipientPoisoning(R, getCodeFromProvider({ request: async () => "0x" }));
  assert.equal(eoa.code, "0x");
  assert.equal(eoa.warning, null);
});
