import test from "node:test";
import assert from "node:assert/strict";
import { createRpcGateway, RpcGatewayError } from "../src/index.ts";

const A = "https://a.rpc";
const B = "https://b.rpc";
const HEAD = 0x1000;
const hex = (n: number): string => "0x" + n.toString(16);
const hash = (byte: string): string => "0x" + byte.repeat(32);

type Block = { number: string; hash: string };

/** Two nodes on chain 1. `block(url, tag)` is read on every call, so a test can change the chain between requests. */
function gateway(block: (url: string, tag: string) => Block) {
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const { method, params } = JSON.parse(String(init?.body)) as { method: string; params: unknown[] };
    const result =
      method === "eth_chainId" ? "0x1" : method === "eth_blockNumber" ? hex(HEAD) : block(String(input), String(params[0]));
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return createRpcGateway({ endpoints: [A, B], expectedChainId: 1, fetchImpl });
}

for (const [tag, lag] of [["finalized", 95], ["safe", 65], ["finalized", 2000]] as const) {
  test(`RpcGateway: a ${tag} block ${lag} blocks behind the head is accepted and evicts nobody`, async () => {
    const gw = gateway(() => ({ number: hex(HEAD - lag), hash: hash("11") }));
    await gw.request("eth_blockNumber");
    const got = await gw.request<Block>("eth_getBlockByNumber", [tag, false]);
    assert.equal(got.number, hex(HEAD - lag));
    assert.equal(gw.evictedEndpoints().size, 0);
  });
}

test("RpcGateway: a latest block far behind the highest head is still rejected as stale", async () => {
  const gw = gateway(() => ({ number: hex(HEAD - 65), hash: hash("11") }));
  await gw.request("eth_blockNumber");
  await assert.rejects(
    () => gw.request("eth_getBlockByNumber", ["latest", false]),
    (e: unknown) => e instanceof RpcGatewayError && e.attempts.every((a) => /behind the highest head/.test(a.error)),
  );
});

for (const [name, headFirst] of [["head known", true], ["no head seen yet", false]] as const) {
  test(`RpcGateway: a reorg near the tip changes a block hash and evicts nobody (${name})`, async () => {
    let current = hash("11");
    const gw = gateway((_url, tag) => ({ number: tag, hash: current }));
    if (headFirst) await gw.request("eth_blockNumber");
    const tip = hex(HEAD - 1);
    assert.equal((await gw.request<Block>("eth_getBlockByNumber", [tip, false])).hash, hash("11"));
    current = hash("22");
    assert.equal((await gw.request<Block>("eth_getBlockByNumber", [tip, false])).hash, hash("22"));
    assert.equal(gw.evictedEndpoints().size, 0);
  });
}

test("RpcGateway: a different hash for a block 64 deep is still rejected", async () => {
  let current = hash("11");
  const gw = gateway((_url, tag) => ({ number: tag, hash: current }));
  await gw.request("eth_blockNumber");
  const deep = hex(HEAD - 64);
  await gw.request("eth_getBlockByNumber", [deep, false]);
  current = hash("22");
  await assert.rejects(
    () => gw.request("eth_getBlockByNumber", [deep, false]),
    (e: unknown) => e instanceof RpcGatewayError && e.attempts.every((a) => /differs from hash/.test(a.error)),
  );
});
