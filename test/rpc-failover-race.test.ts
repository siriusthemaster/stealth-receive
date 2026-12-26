import test from "node:test";
import assert from "node:assert/strict";
import { BlockConsistencyError, ChainIdMismatchError, createRpcGateway, RpcGatewayError } from "../src/index.ts";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

type Handler = (method: string, params: unknown[], signal: AbortSignal | null | undefined) => Response | Promise<Response>;

function hang(signal: AbortSignal | null | undefined): Promise<Response> {
  return new Promise<Response>((_resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason ?? new Error("aborted"));
    signal?.addEventListener("abort", () => reject(signal.reason ?? new Error("aborted")), { once: true });
  });
}

function router(handlers: Record<string, Handler>, log: Array<{ url: string; method: string; at: number }>, t0 = Date.now()) {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const body = JSON.parse(String(init?.body ?? "{}")) as { id: number; method: string; params?: unknown[] };
    log.push({ url, method: body.method, at: Date.now() - t0 });
    const h = handlers[url];
    if (!h) throw new Error(`no handler for ${url}`);
    return h(body.method, body.params ?? [], init?.signal);
  }) as typeof fetch;
}

const okNode = (chain: string, head: string, extra?: Handler): Handler => (method, params, signal) => {
  if (method === "eth_chainId") return jsonResp({ jsonrpc: "2.0", id: 1, result: chain });
  if (extra) return extra(method, params, signal);
  if (method === "eth_blockNumber") return jsonResp({ jsonrpc: "2.0", id: 1, result: head });
  return jsonResp({ jsonrpc: "2.0", id: 1, result: head });
};

test("RPC failover: a stuck node is raced by the NEXT candidate only, one at a time", async () => {
  const log: Array<{ url: string; method: string; at: number }> = [];
  const stuck: Handler = (method, _p, signal) => (method === "eth_chainId" ? jsonResp({ jsonrpc: "2.0", id: 1, result: "0x1" }) : hang(signal));
  const fetchImpl = router(
    {
      "https://stuck-a.rpc": stuck,
      "https://stuck-b.rpc": stuck,
      "https://good-c.rpc": okNode("0x1", "0x55"),
      "https://good-d.rpc": okNode("0x1", "0x55"),
    },
    log,
  );
  const gw = createRpcGateway({
    endpoints: ["https://stuck-a.rpc", "https://stuck-b.rpc", "https://good-c.rpc", "https://good-d.rpc"],
    expectedChainId: 1,
    hedgeDelayMs: 40,
    quickTimeoutMs: 2000,
    budgetMs: 2000,
    fetchImpl,
  });
  assert.equal(await gw.request<string>("eth_blockNumber"), "0x55");
  const firstSeen = (u: string) => log.find((c) => c.url === u)?.at;
  const b = firstSeen("https://stuck-b.rpc");
  const c = firstSeen("https://good-c.rpc");
  assert.ok(b !== undefined && b >= 30, `second candidate joined after the stall threshold (at ${b}ms)`);
  assert.ok(c !== undefined && c >= b! + 30, `third candidate joined one stall threshold after the second (b=${b}, c=${c})`);
  assert.equal(firstSeen("https://good-d.rpc"), undefined, "fourth candidate never needed");
});

test("RPC failover: a node that fails is passed over at once, without waiting for the stall threshold", async () => {
  const log: Array<{ url: string; method: string; at: number }> = [];
  const fetchImpl = router(
    {
      "https://down.rpc": () => jsonResp({}, 503),
      "https://next.rpc": okNode("0x1", "0x9"),
    },
    log,
  );
  const gw = createRpcGateway({
    endpoints: ["https://down.rpc", "https://next.rpc"],
    expectedChainId: 1,
    hedgeDelayMs: 1000,
    budgetMs: 3000,
    fetchImpl,
  });
  const t0 = Date.now();
  assert.equal(await gw.request<string>("eth_blockNumber"), "0x9");
  assert.ok(Date.now() - t0 < 500, "did not wait for the hedge timer");
  assert.ok(gw.evictedEndpoints().has("https://down.rpc"));
});

test("RPC failover: busy and rate-limited nodes are skipped; exhausted nodes rest longer", async () => {
  let clock = 1_000_000;
  const log: Array<{ url: string; method: string; at: number }> = [];
  const fetchImpl = router(
    {
      "https://busy.rpc": (method) =>
        method === "eth_chainId"
          ? jsonResp({ jsonrpc: "2.0", id: 1, result: "0x1" })
          : jsonResp({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "server busy, try again later" } }),
      "https://limited.rpc": () => jsonResp({ error: "Too Many Requests" }, 429),
      "https://exhausted.rpc": (method) =>
        method === "eth_chainId"
          ? jsonResp({ jsonrpc: "2.0", id: 1, result: "0x1" })
          : jsonResp({ jsonrpc: "2.0", id: 1, error: { code: -32005, message: "monthly quota exceeded for current plan" } }),
      "https://ok.rpc": okNode("0x1", "0xa"),
    },
    log,
  );
  const gw = createRpcGateway({
    customRpc: "https://busy.rpc",
    publicEndpoints: ["https://limited.rpc", "https://exhausted.rpc", "https://ok.rpc"],
    expectedChainId: 1,
    restMs: 30_000,
    spentRestMs: 300_000,
    fetchImpl,
    now: () => clock,
  });
  assert.equal(await gw.request<string>("eth_blockNumber"), "0xa");
  const evicted = gw.evictedEndpoints();
  assert.ok(evicted.has("https://busy.rpc"));
  assert.ok(evicted.has("https://limited.rpc"));
  assert.ok(evicted.has("https://exhausted.rpc"));
  assert.equal(evicted.get("https://exhausted.rpc")! - clock, 300_000);
  assert.equal(evicted.get("https://limited.rpc")! - clock, 30_000);

  const before = log.length;
  assert.equal(await gw.request<string>("eth_blockNumber"), "0xa");
  assert.deepEqual([...new Set(log.slice(before).map((c) => c.url))], ["https://ok.rpc"], "resting nodes are skipped");

  clock += 31_000;
  assert.equal(gw.evictedEndpoints().has("https://exhausted.rpc"), true, "exhausted node still resting");
  assert.equal(gw.evictedEndpoints().has("https://limited.rpc"), false);
});

test("RPC failover: custom user RPC leads, public RPCs behind it rotate between requests", async () => {
  const log: Array<{ url: string; method: string; at: number }> = [];
  const fetchImpl = router(
    {
      "https://my-node.example": () => jsonResp({}, 503),
      "https://pub-1.rpc": okNode("0x1", "0x1"),
      "https://pub-2.rpc": okNode("0x1", "0x1"),
      "https://pub-3.rpc": okNode("0x1", "0x1"),
    },
    log,
  );
  const gw = createRpcGateway({
    customRpc: "https://my-node.example",
    publicEndpoints: ["https://pub-1.rpc", "https://pub-2.rpc", "https://pub-3.rpc"],
    expectedChainId: 1,
    restMs: 0,
    fetchImpl,
  });
  const leaders: string[] = [];
  for (let i = 0; i < 3; i++) {
    const before = log.length;
    await gw.request("eth_blockNumber");
    const calls = log.slice(before).map((c) => c.url);
    assert.equal(calls[0], "https://my-node.example", "custom RPC is asked first");
    leaders.push(calls.find((u) => u !== "https://my-node.example")!);
  }
  assert.deepEqual(leaders, ["https://pub-1.rpc", "https://pub-2.rpc", "https://pub-3.rpc"]);
});

test("RPC failover: healthy custom user RPC keeps leading and public RPCs are not contacted", async () => {
  const log: Array<{ url: string; method: string; at: number }> = [];
  const fetchImpl = router(
    {
      "https://my-node.example": okNode("0x1", "0x77"),
      "https://pub-1.rpc": okNode("0x1", "0x77"),
    },
    log,
  );
  const gw = createRpcGateway({ customRpc: "https://my-node.example", publicEndpoints: ["https://pub-1.rpc"], expectedChainId: 1, fetchImpl });
  for (let i = 0; i < 3; i++) assert.equal(await gw.request<string>("eth_blockNumber"), "0x77");
  assert.equal(log.filter((c) => c.url === "https://pub-1.rpc").length, 0);
});

test("RPC failover: mismatched chainId is rejected even when it answers first in a race", async () => {
  const log: Array<{ url: string; method: string; at: number }> = [];
  const fetchImpl = router(
    {
      "https://slow-mainnet.rpc": (method, _p, signal) => {
        if (method === "eth_chainId") return jsonResp({ jsonrpc: "2.0", id: 1, result: "0x1" });
        return new Promise<Response>((resolve, reject) => {
          const t = setTimeout(() => resolve(jsonResp({ jsonrpc: "2.0", id: 1, result: "0x100" })), 120);
          signal?.addEventListener("abort", () => {
            clearTimeout(t);
            reject(signal.reason ?? new Error("aborted"));
          }, { once: true });
        });
      },
      "https://sepolia.rpc": okNode("0xaa36a7", "0x999"),
    },
    log,
  );
  const gw = createRpcGateway({
    endpoints: ["https://slow-mainnet.rpc", "https://sepolia.rpc"],
    expectedChainId: 1,
    hedgeDelayMs: 20,
    budgetMs: 2000,
    fetchImpl,
  });
  assert.equal(await gw.request<string>("eth_blockNumber"), "0x100");
  assert.ok(log.some((c) => c.url === "https://sepolia.rpc"), "wrong-chain node was raced in");
  assert.ok(gw.evictedEndpoints().has("https://sepolia.rpc"));

  const allWrong = createRpcGateway({ customRpc: "https://sepolia.rpc", publicEndpoints: [], expectedChainId: 1, fetchImpl });
  await assert.rejects(() => allWrong.request("eth_blockNumber"), (e: unknown) => e instanceof ChainIdMismatchError);
});

test("RPC failover: stale or malformed heads and mismatched block numbers are not trusted", async () => {
  const log: Array<{ url: string; method: string; at: number }> = [];
  let freshDown = false;
  const fetchImpl = router(
    {
      "https://fresh.rpc": (method) => {
        if (freshDown) return jsonResp({}, 503);
        if (method === "eth_chainId") return jsonResp({ jsonrpc: "2.0", id: 1, result: "0x1" });
        if (method === "eth_getBlockByNumber") {
          return jsonResp({ jsonrpc: "2.0", id: 1, result: { number: "0x6", hash: "0x" + "22".repeat(32) } });
        }
        return jsonResp({ jsonrpc: "2.0", id: 1, result: "0x1000" });
      },
      "https://stale.rpc": okNode("0x1", "0x100", (method) => {
        if (method === "eth_blockNumber") return jsonResp({ jsonrpc: "2.0", id: 1, result: "0x100" });
        if (method === "eth_getBlockByNumber") {
          return jsonResp({ jsonrpc: "2.0", id: 1, result: { number: "0x5", hash: "0x" + "11".repeat(32) } });
        }
        return jsonResp({ jsonrpc: "2.0", id: 1, result: null });
      }),
    },
    log,
  );
  const gw = createRpcGateway({
    endpoints: ["https://fresh.rpc", "https://stale.rpc"],
    expectedChainId: 1,
    maxHeadLag: 64,
    restMs: 0,
    fetchImpl,
  });
  assert.equal(await gw.request<string>("eth_blockNumber"), "0x1000");
  freshDown = true;
  await assert.rejects(
    () => gw.request("eth_blockNumber"),
    (e: unknown) => e instanceof RpcGatewayError && e.attempts.some((a) => /behind the highest head/.test(a.error)),
  );

  freshDown = false;
  // fresh is down, stale answers block 0x5 for a request for block 0x6: rejected.
  freshDown = true;
  await assert.rejects(
    () => gw.request("eth_getBlockByNumber", ["0x6", false]),
    (e: unknown) => e instanceof RpcGatewayError && e.attempts.some((a) => /asked for block 6 but got block 5/.test(a.error)),
  );
  // fresh is back and returns the requested block.
  freshDown = false;
  const blk = (await gw.request("eth_getBlockByNumber", ["0x6", false])) as { number: string };
  assert.equal(blk.number, "0x6");

  const malformed = createRpcGateway({
    endpoints: ["https://bad.rpc"],
    expectedChainId: 1,
    fetchImpl: router({ "https://bad.rpc": okNode("0x1", "0x0123") }, log),
  });
  await assert.rejects(
    () => malformed.request("eth_blockNumber"),
    (e: unknown) => e instanceof RpcGatewayError && e.attempts.some((a) => /canonical hex/.test(a.error)),
  );
});

test("RPC failover: a slow node that loses the race rests briefly and is asked last next time", async () => {
  let clock = 5_000_000;
  const log: Array<{ url: string; method: string; at: number }> = [];
  const fetchImpl = router(
    {
      "https://slow.rpc": (method, _p, signal) => {
        if (method === "eth_chainId") return jsonResp({ jsonrpc: "2.0", id: 1, result: "0x1" });
        return new Promise<Response>((resolve, reject) => {
          const t = setTimeout(() => resolve(jsonResp({ jsonrpc: "2.0", id: 1, result: "0x1" })), 400);
          signal?.addEventListener("abort", () => {
            clearTimeout(t);
            reject(signal.reason ?? new Error("aborted"));
          }, { once: true });
        });
      },
      "https://fast.rpc": okNode("0x1", "0x2"),
    },
    log,
  );
  const gw = createRpcGateway({
    endpoints: ["https://slow.rpc", "https://fast.rpc"],
    expectedChainId: 1,
    hedgeDelayMs: 20,
    slowRestMs: 10_000,
    budgetMs: 2000,
    fetchImpl,
    now: () => clock,
  });
  assert.equal(await gw.request<string>("eth_blockNumber"), "0x2");
  assert.ok(gw.evictedEndpoints().has("https://slow.rpc"));
  const before = log.length;
  assert.equal(await gw.request<string>("eth_blockNumber"), "0x2");
  assert.equal(log[before]?.url, "https://fast.rpc", "slow node asked last");
});
