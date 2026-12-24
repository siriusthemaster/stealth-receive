/**
 * A-437 (rule adopted from z0r0z/tacit PR 494): deriving or showing a stealth meta-address or a receive
 * address makes 0 outbound calls and 0 writes (fetch, XMLHttpRequest, sendBeacon, WebSocket,
 * localStorage, sessionStorage, IndexedDB, clipboard), and the address is shown only when the chain id
 * and the deployment config (announcer, registry, scheme ids) are verified. Scheme 1 and ERC-8441
 * scheme 3.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
  ANNOUNCER,
  REGISTRY,
  WORKED_EXAMPLE,
  buildPayLink,
  deriveStealthAddress,
  encodeMetaAddress,
  gateAddressDisplay,
  generateStealthKeys,
  metaUri,
  parseMetaAddress,
  type DeploymentConfig,
} from "../src/index.ts";
import { generatePqKeys, metaAddressToUri, decodeMetaAddress, preparePqPayment } from "../src/pq/index.ts";
import { fromHex } from "../src/pq/bytes.ts";
import { INJECTIONS, withIoSentinel } from "./support/io-sentinel.ts";

const ETH: DeploymentConfig = { chainId: 1, announcer: ANNOUNCER, registry: REGISTRY, schemeIds: [1, 3] };
const BASE: DeploymentConfig = { ...ETH, chainId: 8453 };
const PQ_MASTER = "0x" + "11".repeat(32);
const ZERO_IO = { fetch: 0, xhr: 0, beacon: 0, websocket: 0, storageWrites: 0, indexedDB: 0, clipboard: 0 };

test("sentinel self-test: every injected call or write is counted, so the zero assertions can fail", async () => {
  for (const [name, inject] of INJECTIONS) {
    const run = await withIoSentinel(() => gateAddressDisplay({ observedChainId: 1, config: ETH, schemeId: 1, derive: () => (inject(), "0xabc") }));
    assert.equal(run.total, 1, `${name} not detected`);
  }
});

test("scheme 1: key generation, meta-address, URI, pay link and one-time address make 0 calls and 0 writes", async () => {
  const run = await withIoSentinel(() => {
    const keys = generateStealthKeys();
    const meta = encodeMetaAddress(keys.PSpend, keys.PView);
    parseMetaAddress(meta);
    const uri = metaUri(meta);
    const link = buildPayLink(meta);
    const pay = deriveStealthAddress(WORKED_EXAMPLE.P_spend.slice(2) + WORKED_EXAMPLE.P_view.slice(2));
    const shownMeta = gateAddressDisplay({ observedChainId: "0x1", config: ETH, schemeId: 1, derive: () => uri });
    const shownPay = gateAddressDisplay({ observedChainId: 8453n, config: BASE, schemeId: 1, derive: () => pay.stealthAddress });
    return { uri, link, shownMeta, shownPay, pay };
  });
  assert.deepEqual(run.counts, ZERO_IO);
  assert.equal(run.result.shownMeta.status, "verified");
  assert.equal(run.result.shownMeta.address, run.result.uri);
  assert.equal(run.result.shownPay.address, run.result.pay.stealthAddress);
  assert.match(run.result.pay.stealthAddress, /^0x[0-9a-fA-F]{40}$/);
});

test("scheme 3: ERC-8441 keys, meta-address URI and one-time address make 0 calls and 0 writes", async () => {
  const run = await withIoSentinel(() => {
    const keys = generatePqKeys({ master: PQ_MASTER });
    const uri = metaAddressToUri(decodeMetaAddress(fromHex(keys.metaAddress)));
    const pay = preparePqPayment({ metaAddress: keys.metaAddress, amountWei: 1n });
    const shownMeta = gateAddressDisplay({ observedChainId: 1, config: ETH, schemeId: 3, derive: () => uri });
    const shownPay = gateAddressDisplay({ observedChainId: 1, config: ETH, schemeId: 3, derive: () => pay.stealthAddress });
    return { keys, uri, pay, shownMeta, shownPay };
  });
  assert.deepEqual(run.counts, ZERO_IO);
  assert.equal(run.result.uri, run.result.keys.metaUri);
  assert.equal(run.result.shownMeta.status, "verified");
  assert.equal(run.result.shownMeta.address, run.result.keys.metaUri);
  assert.equal(run.result.shownPay.address, run.result.pay.stealthAddress);
});

const UNVERIFIED: ReadonlyArray<readonly [string, unknown, unknown, number, RegExp]> = [
  ["no chain id from the wallet", null, ETH, 1, /Chain id not verified/],
  ["garbage chain id", "mainnet", ETH, 3, /Chain id not verified/],
  ["wallet on another chain", 8453, ETH, 1, /Chain id mismatch/],
  ["chain without a verified deployment", 31337, { ...ETH, chainId: 31337 }, 1, /No verified deployment/],
  ["swapped announcer", 1, { ...ETH, announcer: "0x" + "12".repeat(20) }, 1, /Announcer/],
  ["swapped registry", 1, { ...ETH, registry: "0x" + "34".repeat(20) }, 3, /Registry/],
  ["scheme 3 not in config", 1, { ...ETH, schemeIds: [1] }, 3, /Scheme id 3/],
  ["scheme 1 not in config", 1, { ...ETH, schemeIds: [3] }, 1, /Scheme id 1/],
  ["unknown extra scheme id", 1, { ...ETH, schemeIds: [1, 3, 9] }, 1, /Scheme id 9/],
  ["config missing", 1, null, 1, /config missing/],
  ["malformed announcer", 1, { ...ETH, announcer: "0x1234" }, 1, /announcer/],
  ["empty scheme ids", 1, { ...ETH, schemeIds: [] }, 3, /scheme ids/],
];

test("unverified chain id or config hides the address, shows an error, never derives, 0 calls and 0 writes", async () => {
  for (const [name, observedChainId, config, schemeId, error] of UNVERIFIED) {
    let derived = 0;
    const run = await withIoSentinel(() =>
      gateAddressDisplay({ observedChainId, config, schemeId, derive: () => (derived++, "st:eth:0xshould-not-show") }),
    );
    assert.deepEqual(run.counts, ZERO_IO, name);
    assert.equal(derived, 0, `${name}: derive ran`);
    assert.equal(run.result.status, "unverified", name);
    assert.equal(run.result.address, null, name);
    assert.match(run.result.error ?? "", error, name);
    assert.doesNotMatch(JSON.stringify(run.result), /should-not-show/, name);
  }
});

test("a derive that throws hides the address and shows an error", async () => {
  const run = await withIoSentinel(() =>
    gateAddressDisplay({ observedChainId: 1, config: ETH, schemeId: 1, derive: () => metaUri(encodeMetaAddress("0x02", "0x03")) + deriveStealthAddress("0x00").stealthAddress }),
  );
  assert.deepEqual(run.counts, ZERO_IO);
  assert.equal(run.result.address, null);
  assert.match(run.result.error ?? "", /Address not derived/);
});
