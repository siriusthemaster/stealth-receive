import test from "node:test";
import assert from "node:assert/strict";
import { ChainIdMismatchError, createRpcGateway, RpcGatewayError } from "../src/index.ts";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

test("RpcGateway: serves from healthy primary and exposes EIP-1193 adapter", async () => {
  const calls: Array<{ url: string; method: string }> = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = JSON.parse(String(init?.body ?? "{}")) as { id: number; method: string };
    calls.push({ url, method: body.method });
    if (body.method === "eth_chainId") return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0x1" });
    if (body.method === "eth_blockNumber") return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0x100" });
    throw new Error(`unexpected ${body.method}`);
  }) as typeof fetch;

  const gw = createRpcGateway({
    endpoints: ["https://primary.rpc", "https://fallback.rpc"],
    expectedChainId: 1,
    fetchImpl,
  });

  const provider = gw.eip1193();
  assert.equal(await provider.request({ method: "eth_blockNumber" }), "0x100");
  assert.equal(await provider.request({ method: "eth_blockNumber" }), "0x100");
  assert.equal(calls.filter((c) => c.url === "https://fallback.rpc").length, 0);
  assert.equal(calls.filter((c) => c.method === "eth_chainId").length, 1);
});

test("RpcGateway: fast-evicts stalled primary via hedged racing fallback", async () => {
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = JSON.parse(String(init?.body ?? "{}")) as { id: number; method: string };
    if (url === "https://stalled.rpc") {
      return await new Promise<Response>((_resolve, reject) => {
        const sig = init?.signal;
        if (sig?.aborted) return reject(sig.reason ?? new Error("aborted"));
        sig?.addEventListener("abort", () => reject(sig.reason ?? new Error("aborted")), { once: true });
      });
    }
    if (body.method === "eth_chainId") return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0x1" });
    if (body.method === "eth_blockNumber") return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0x42" });
    throw new Error(`unexpected ${body.method}`);
  }) as typeof fetch;

  const gw = createRpcGateway({
    endpoints: ["https://stalled.rpc", "https://fast.rpc"],
    expectedChainId: 1,
    quickTimeoutMs: 40,
    budgetMs: 500,
    hedgeDelayMs: 15,
    fetchImpl,
  });

  assert.equal(await gw.request<string>("eth_blockNumber"), "0x42");
});

test("RpcGateway: immediately evicts HTTP 429 and JSON-RPC -32005 rate-limited endpoints", async () => {
  let clock = 100_000;
  const calls: string[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push(url);
    const body = JSON.parse(String(init?.body ?? "{}")) as { id: number; method: string };
    if (url === "https://rl429.rpc") return jsonResp({ error: "Too Many Requests" }, 429);
    if (url === "https://rlquota.rpc") {
      if (body.method === "eth_chainId") return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0x1" });
      return jsonResp({ jsonrpc: "2.0", id: body.id, error: { code: -32005, message: "rate limit exceeded" } });
    }
    if (body.method === "eth_chainId") return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0x1" });
    return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0x7" });
  }) as typeof fetch;

  const gw = createRpcGateway({
    endpoints: ["https://rl429.rpc", "https://rlquota.rpc", "https://ok.rpc"],
    expectedChainId: 1,
    restMs: 30_000,
    fetchImpl,
    now: () => clock,
  });

  assert.equal(await gw.request<string>("eth_blockNumber"), "0x7");
  assert.ok(gw.evictedEndpoints().has("https://rl429.rpc"));
  assert.ok(gw.evictedEndpoints().has("https://rlquota.rpc"));

  const before = calls.length;
  assert.equal(await gw.request<string>("eth_blockNumber"), "0x7");
  assert.deepEqual(calls.slice(before), ["https://ok.rpc"]);

  clock += 31_000;
  assert.equal(gw.evictedEndpoints().size, 0);
});

test("RpcGateway: rejects wrong chainId and fails over; throws ChainIdMismatchError when all mismatch", async () => {
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = JSON.parse(String(init?.body ?? "{}")) as { id: number; method: string };
    if (url === "https://wrong.rpc") {
      return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0xa" }); // Optimism 10
    }
    if (body.method === "eth_chainId") return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0x1" });
    return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0xbeef" });
  }) as typeof fetch;

  const gw = createRpcGateway({
    endpoints: ["https://wrong.rpc", "https://mainnet.rpc"],
    expectedChainId: 1,
    fetchImpl,
  });

  assert.equal(await gw.request<string>("eth_blockNumber"), "0xbeef");
  assert.ok(gw.evictedEndpoints().has("https://wrong.rpc"));

  const gwAllWrong = createRpcGateway({
    endpoints: ["https://wrong.rpc"],
    expectedChainId: 1,
    fetchImpl,
  });
  await assert.rejects(
    () => gwAllWrong.request("eth_blockNumber"),
    (err: unknown) => err instanceof ChainIdMismatchError && err.expectedChainId === 1n && err.actualChainId === 10n,
  );
});

test("RpcGateway: genuine execution revert does not evict healthy node; all-down throws RpcGatewayError", async () => {
  const revertFetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as { id: number; method: string };
    if (body.method === "eth_chainId") return jsonResp({ jsonrpc: "2.0", id: body.id, result: "0x1" });
    return jsonResp({ jsonrpc: "2.0", id: body.id, error: { code: 3, message: "execution reverted" } });
  }) as typeof fetch;

  const gw = createRpcGateway({ endpoints: ["https://a.rpc", "https://b.rpc"], expectedChainId: 1, fetchImpl: revertFetch });
  await assert.rejects(() => gw.request("eth_call", [{}]), /execution reverted/);
  assert.equal(gw.evictedEndpoints().size, 0);

  const downFetch = (async () => jsonResp({}, 503)) as typeof fetch;
  const gwDown = createRpcGateway({ endpoints: ["https://a.rpc", "https://b.rpc"], expectedChainId: 1, fetchImpl: downFetch });
  await assert.rejects(
    () => gwDown.request("eth_blockNumber"),
    (err: unknown) => err instanceof RpcGatewayError && err.attempts.length === 2,
  );
});
