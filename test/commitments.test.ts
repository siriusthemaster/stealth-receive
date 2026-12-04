import test from "node:test";
import assert from "node:assert/strict";
import {
  COMMITTED_TOPIC,
  CommitmentMismatchError,
  assertCommitmentMatches,
  buildCommitHashTx,
  buildCommitKeysTx,
  commitmentOfBytes,
  committedLogFilter,
  decodeCommitmentResult,
  encodeCommitHash,
  encodeCommitKeys,
  encodeCommitmentOf,
  encodeRegisterCommitment,
  fetchCommittedBytes,
  parseCommittedLog,
  readCommitment,
  verifyCommitment,
  type Rpc,
} from "../src/index.ts";
import { keccak256, parseHex, selector, toHex } from "../src/hex.ts";
import { readFileSync } from "node:fs";

const META = readFileSync(new URL("./fixtures/meta_scheme3.hex", import.meta.url), "utf8").trim();
const COMMITMENT = "0xc8fc86e6a0eb27f8fc2ea53c029adfd9fa507674ad985768fd5157b427a84934";
const REGISTRY = "0x0201A0e95407A48c76825Ec0DB7626037553F954";
const ALICE = "0xb891E1B5299A578b2d3C2157f53E30A3658721D4";
const w = (h: string) => h.replace(/^0x/, "").toLowerCase().padStart(64, "0");

/** The log a commitKeys call emits: data = abi(bytes). */
function committedLog(bytesHex: string, extra = {}) {
  const raw = bytesHex.replace(/^0x/, "");
  const padded = raw.padEnd(Math.ceil(raw.length / 64) * 64, "0");
  return {
    topics: [COMMITTED_TOPIC, "0x" + w(ALICE), "0x" + w("3"), commitmentOfBytes(bytesHex)],
    data: "0x" + w("20") + w((raw.length / 2).toString(16)) + padded,
    blockNumber: "0x10",
    transactionHash: "0xab",
    logIndex: "0x0",
    ...extra,
  };
}

test("selectors and event topic match the IERC6538Commitments interface", () => {
  assert.equal(selector("commitKeys(uint256,bytes)"), "0x6d4b01d5");
  assert.equal(selector("commitHash(uint256,bytes32)"), "0x1321587a");
  assert.equal(selector("commitmentOf(address,uint256)"), "0xce40e671");
  assert.equal(toHex(keccak256(new TextEncoder().encode("StealthMetaAddressCommitted(address,uint256,bytes32,bytes)"))), COMMITTED_TOPIC);
});

test("commitKeys calldata layout: schemeId, offset 0x40, length 1250, padded bytes", () => {
  const data = encodeCommitKeys(META);
  const body = data.slice(10);
  assert.equal(data.slice(0, 10), "0x6d4b01d5");
  assert.equal(body.slice(0, 64), w("3"));
  assert.equal(body.slice(64, 128), w("40"));
  assert.equal(body.slice(128, 192), w((1250).toString(16)));
  assert.equal(body.slice(192, 192 + 2500), META.slice(2));
  assert.equal(body.length, 192 + 40 * 64);
  assert.equal(encodeCommitKeys(parseHex(META), 3), data);
  assert.throws(() => encodeCommitKeys("0x"));
  assert.throws(() => encodeCommitKeys("0xzz"));
});

test("commitHash and commitmentOf calldata", () => {
  assert.equal(commitmentOfBytes(META), COMMITMENT);
  assert.equal(encodeCommitHash(COMMITMENT), "0x1321587a" + w("3") + COMMITMENT.slice(2));
  assert.equal(encodeCommitmentOf(ALICE), "0xce40e671" + w(ALICE) + w("3"));
  assert.throws(() => encodeCommitHash("0x1234"));
  assert.throws(() => encodeCommitmentOf("0x1234"));
});

test("transaction builders", () => {
  const keys = buildCommitKeysTx({ registry: REGISTRY.toLowerCase(), meta: META });
  assert.deepEqual(keys, { to: REGISTRY, value: "0x0", data: encodeCommitKeys(META) });
  const viaMeta = buildCommitHashTx({ registry: REGISTRY, meta: META });
  const viaHash = buildCommitHashTx({ registry: REGISTRY, commitment: COMMITMENT });
  assert.deepEqual(viaMeta, viaHash);
  assert.throws(() => buildCommitHashTx({ registry: REGISTRY }));
  assert.throws(() => buildCommitHashTx({ registry: REGISTRY, meta: META, commitment: COMMITMENT }));
});

test("Section 4.3: the registry convention refuses schemeId 3", () => {
  assert.throws(() => encodeRegisterCommitment(COMMITMENT, 3), /schemeId 3/);
  const data = encodeRegisterCommitment(COMMITMENT, 4);
  assert.equal(data.slice(0, 10), selector("registerKeys(uint256,bytes)"));
  assert.ok(data.endsWith(COMMITMENT.slice(2)));
});

test("verifyCommitment and assertCommitmentMatches", () => {
  assert.equal(verifyCommitment(META, COMMITMENT), true);
  assert.equal(verifyCommitment(parseHex(META), parseHex(COMMITMENT)), true);
  assert.equal(verifyCommitment(META.slice(0, -2) + "00", COMMITMENT), false);
  assert.throws(() => assertCommitmentMatches("0x1234", COMMITMENT), CommitmentMismatchError);
  assert.deepEqual(assertCommitmentMatches(META, COMMITMENT), parseHex(META));
});

test("decodeCommitmentResult: zero means not committed", () => {
  assert.equal(decodeCommitmentResult("0x" + "00".repeat(32)), null);
  assert.equal(decodeCommitmentResult(COMMITMENT), COMMITMENT);
  assert.throws(() => decodeCommitmentResult("0x00"));
});

test("parseCommittedLog reads commitKeys and commitHash logs, ignores other events", () => {
  const full = parseCommittedLog(committedLog(META));
  assert.ok(full);
  assert.equal(full.registrant, ALICE);
  assert.equal(full.schemeId, 3n);
  assert.equal(full.commitment, COMMITMENT);
  assert.equal(full.stealthMetaAddress, META);
  assert.equal(full.blockNumber, 16);

  const hashOnly = parseCommittedLog({ ...committedLog(META), data: "0x" + w("20") + w("0") });
  assert.equal(hashOnly?.stealthMetaAddress, "0x");

  assert.equal(parseCommittedLog({ ...committedLog(META), topics: ["0x01"] }), null);
  assert.equal(parseCommittedLog({ ...committedLog(META), data: "0x00" }), null);
  assert.equal(parseCommittedLog({ ...committedLog(META), data: "0x" + w("20") + w("ffff") }), null);
});

test("committedLogFilter", () => {
  const f = committedLogFilter({ registry: REGISTRY, registrant: ALICE, schemeId: 3, commitment: COMMITMENT, fromBlock: 255 });
  assert.deepEqual(f.topics, [COMMITTED_TOPIC, "0x" + w(ALICE), "0x" + w("3"), COMMITMENT]);
  assert.equal(f.fromBlock, "0xff");
  assert.equal(committedLogFilter({ registry: REGISTRY, registrant: ALICE }).topics.length, 2);
});

/** A fake chain: commitmentOf answers from `commitment`, getLogs from `logs`. */
function fakeRpc(commitment: string, logs: unknown[], seen: string[] = []): Rpc {
  return async ({ method }) => {
    seen.push(method);
    if (method === "eth_call") return commitment;
    if (method === "eth_getLogs") return logs;
    if (method === "eth_blockNumber") return "0x20";
    throw new Error("unexpected " + method);
  };
}

test("readCommitment and fetchCommittedBytes against a fake chain", async () => {
  const rpc = fakeRpc(COMMITMENT, [committedLog(META)]);
  assert.equal(await readCommitment(rpc, { registry: REGISTRY, registrant: ALICE }), COMMITMENT);
  const found = await fetchCommittedBytes(rpc, { registry: REGISTRY, registrant: ALICE });
  assert.equal(found?.bytes, META);
  assert.equal(found?.log.registrant, ALICE);

  const provider = { request: rpc as Extract<Rpc, Function> };
  assert.equal((await fetchCommittedBytes(provider, { registry: REGISTRY, registrant: ALICE }))?.commitment, COMMITMENT);
});

test("fetchCommittedBytes ignores logs whose bytes do not match, and empty ones", async () => {
  const forged = committedLog(META.slice(0, -2) + "00", { topics: [COMMITTED_TOPIC, "0x" + w(ALICE), "0x" + w("3"), COMMITMENT] });
  const empty = { ...committedLog(META), data: "0x" + w("20") + w("0") };
  const rpc = fakeRpc(COMMITMENT, [forged, empty]);
  assert.equal(await fetchCommittedBytes(rpc, { registry: REGISTRY, registrant: ALICE }), null);
});

test("fetchCommittedBytes: nothing committed returns null without reading logs, chunking walks back", async () => {
  const seen: string[] = [];
  assert.equal(await fetchCommittedBytes(fakeRpc("0x" + "00".repeat(32), [], seen), { registry: REGISTRY, registrant: ALICE }), null);
  assert.deepEqual(seen, ["eth_call"]);

  let calls = 0;
  const walking: Rpc = async ({ method, params }) => {
    if (method === "eth_call") return COMMITMENT;
    if (method === "eth_blockNumber") return "0x20";
    calls++;
    const range = params![0] as { fromBlock: string };
    return range.fromBlock === "0x0" ? [committedLog(META)] : [];
  };
  const found = await fetchCommittedBytes(walking, { registry: REGISTRY, registrant: ALICE, chunk: 16 });
  assert.equal(found?.bytes, META);
  assert.equal(calls, 3);
});
