import test from "node:test";
import assert from "node:assert/strict";
import { createRpcGateway, RpcGatewayError } from "../src/index.ts";

type RpcError = { code: number; message: string; data?: unknown };

const A = "https://a.rpc";
const B = "https://b.rpc";

/** Two chain 1 nodes. `errors[url]` is what that node answers to everything except eth_chainId. */
function gateway(errors: Record<string, RpcError>, opts: { endpoints?: string[]; chainIdErrors?: Record<string, RpcError> } = {}) {
  const calls: string[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const { id, method } = JSON.parse(String(init?.body)) as { id: number; method: string };
    calls.push(`${url} ${method}`);
    const error = method === "eth_chainId" ? opts.chainIdErrors?.[url] : errors[url];
    const result = method === "eth_chainId" ? "0x1" : "0x64";
    return new Response(JSON.stringify({ jsonrpc: "2.0", id, ...(error ? { error } : { result }) }));
  }) as typeof fetch;
  return { gw: createRpcGateway({ endpoints: opts.endpoints ?? [A, B], expectedChainId: 1, fetchImpl }), calls };
}

const NODE_SIDE: RpcError[] = [
  { code: -32601, message: "the method eth_call does not exist/is not available" },
  { code: -32603, message: "Internal error" },
  { code: -32004, message: "Method not supported" },
  { code: -32001, message: "Resource not found" },
  { code: -32002, message: "Resource not available" },
  { code: -32000, message: "header not found" },
  { code: -32000, message: "missing trie node 1234 (path )" },
  { code: -32000, message: "historical state 0xabc is not available" },
];

for (const error of NODE_SIDE) {
  test(`RpcGateway: "${error.message}" (${error.code}) from one node is answered by the next, without resting the first`, async () => {
    const { gw } = gateway({ [A]: error });
    assert.equal(await gw.request("eth_call", [{}, "latest"]), "0x64");
    assert.equal(gw.evictedEndpoints().size, 0, "the node still answers other methods, so it keeps its place");
  });
}

const FINAL: RpcError[] = [
  { code: 3, message: "execution reverted" },
  { code: -32603, message: "VM Exception while processing transaction: reverted with reason string 'no'" },
  { code: -32603, message: "Internal JSON-RPC error.", data: "0x08c379a0" },
  { code: -32000, message: "insufficient funds for gas * price + value" },
  { code: -32000, message: "nonce too low" },
  { code: -32602, message: "invalid argument 0" },
];

for (const error of FINAL) {
  test(`RpcGateway: "${error.message}" (${error.code}) is the chain's answer: thrown with its code, next node not asked`, async () => {
    const { gw, calls } = gateway({ [A]: error });
    await assert.rejects(
      () => gw.request("eth_call", [{}, "latest"]),
      (e: unknown) => (e as RpcError).code === error.code && (e as RpcError).message === error.message && (e as RpcError).data === error.data,
    );
    assert.ok(!calls.some((c) => c.startsWith(B)));
  });
}

test("RpcGateway: a node that cannot answer eth_chainId is passed over", async () => {
  const { gw } = gateway({}, { chainIdErrors: { [A]: { code: -32603, message: "Internal error" } } });
  assert.equal(await gw.request("eth_blockNumber"), "0x64");
});

test("RpcGateway: a revert from the second node stays final after the first node fails", async () => {
  const { gw } = gateway({ [A]: { code: -32000, message: "header not found" }, [B]: { code: 3, message: "execution reverted" } });
  await assert.rejects(() => gw.request("eth_call", [{}, "latest"]), (e: unknown) => (e as RpcError).code === 3);
});

test("RpcGateway: when every node fails on its own side, the error lists each node and message", async () => {
  const error = { code: -32000, message: "header not found" };
  const both = gateway({ [A]: error, [B]: error });
  await assert.rejects(
    () => both.gw.request("eth_call", [{}, "latest"]),
    (e: unknown) => e instanceof RpcGatewayError && e.attempts.length === 2 && e.attempts.every((a) => /-32000: header not found/.test(a.error)),
  );
  const single = gateway({ [A]: error }, { endpoints: [A] });
  await assert.rejects(() => single.gw.request("eth_call", [{}, "latest"]), (e: unknown) => e instanceof RpcGatewayError && /header not found/.test(e.message));
});
