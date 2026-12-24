// Local anvil mainnet fork for the A-438 recovery test. Everything runs against 127.0.0.1:
// the fork URL is only read (state at the fork block), no transaction leaves this machine.
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createServer } from "node:net";

export type Rpc = (method: string, params?: unknown[]) => Promise<any>;

/** Anvil default dev accounts (public test mnemonic, never funded anywhere real). Unlocked inside anvil. */
export const DEV = [
  "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
  "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
  "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
  "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
] as const;

/** Public mainnet RPC used when FORK_URL is not set. Read only: anvil fetches fork state from it. */
export const DEFAULT_FORK_URL = "https://ethereum-rpc.publicnode.com";

export function anvilMissing(): string | null {
  const r = spawnSync("anvil", ["--version"], { encoding: "utf8" });
  return r.status === 0 ? null : "anvil not on PATH";
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => resolve(port));
    });
  });
}

export function rpcAt(url: string): Rpc {
  let id = 0;
  return async (method, params = []) => {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
    });
    const body = (await res.json()) as { result?: unknown; error?: { message?: string } };
    if (body.error) throw new Error(`${method}: ${body.error.message ?? "error"}`);
    return body.result;
  };
}

/** EIP-2935 block hash history and EIP-4788 beacon roots: every new block writes to them (8191-slot ring buffers). */
const HISTORY = "0x0000F90827F1C53a10cb7A02335B175320002935";
const BEACON_ROOTS = "0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02";
const RING = 8191;

/**
 * Speed only, no effect on what the test checks: on a fork each mined block makes anvil fetch the system-contract
 * slot it is about to overwrite from the remote RPC (about 0.3 s per block). Setting every ring slot locally first,
 * in batched JSON-RPC calls to 127.0.0.1, removes that round trip. The local fork then answers 0 for historical
 * block hashes and beacon roots older than the fork, which nothing in these tests reads.
 */
async function warmSystemContracts(url: string): Promise<void> {
  const zero = "0x" + "0".repeat(64);
  const calls: unknown[] = [];
  const slot = (n: number) => "0x" + n.toString(16).padStart(64, "0");
  for (let i = 0; i < RING; i++) calls.push([HISTORY, slot(i), zero]);
  for (let i = 0; i < 2 * RING; i++) calls.push([BEACON_ROOTS, slot(i), zero]);
  for (let a = 0; a < calls.length; a += 2000) {
    const batch = calls.slice(a, a + 2000).map((params, k) => ({ jsonrpc: "2.0", id: a + k, method: "anvil_setStorageAt", params }));
    const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(batch) });
    const out = (await res.json()) as Array<{ error?: { message?: string } }>;
    const bad = out.find((r) => r.error);
    if (bad) throw new Error(`anvil_setStorageAt: ${bad.error!.message}`);
  }
}

export type Fork = { rpc: Rpc; url: string; forkBlock: number; chainId: number; stop: () => void };

export async function startFork(forkUrl = process.env.FORK_URL || DEFAULT_FORK_URL): Promise<Fork> {
  const port = await freePort();
  const child: ChildProcess = spawn(
    "anvil",
    ["--fork-url", forkUrl, "--port", String(port), "--host", "127.0.0.1", "--silent", "--no-storage-caching"],
    { stdio: "ignore" },
  );
  const url = `http://127.0.0.1:${port}`;
  const rpc = rpcAt(url);
  const stop = () => {
    if (child.exitCode === null) child.kill("SIGTERM");
  };
  const deadline = Date.now() + 60_000;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`anvil exited with code ${child.exitCode}`);
    try {
      const chainId = Number(await rpc("eth_chainId"));
      const forkBlock = Number(await rpc("eth_blockNumber"));
      await warmSystemContracts(url);
      return { rpc, url, forkBlock, chainId, stop };
    } catch {
      if (Date.now() > deadline) {
        stop();
        throw new Error("anvil fork did not come up within 60 s");
      }
      await new Promise((r) => setTimeout(r, 250));
    }
  }
}

/** Send a tx from an unlocked dev account and wait for a successful receipt (anvil automines). */
export async function send(rpc: Rpc, tx: { from: string; to: string; value?: string; data?: string }): Promise<any> {
  const hash = await rpc("eth_sendTransaction", [{ ...tx, value: tx.value ?? "0x0", data: tx.data ?? "0x" }]);
  let receipt: any = null;
  for (let i = 0; i < 100 && !receipt; i++) {
    receipt = await rpc("eth_getTransactionReceipt", [hash]);
    if (!receipt) await new Promise((r) => setTimeout(r, 100));
  }
  if (!receipt || receipt.status !== "0x1") throw new Error(`tx ${hash} failed: ${JSON.stringify({ to: tx.to, dataBytes: ((tx.data ?? "0x").length - 2) / 2, status: receipt?.status ?? null, gasUsed: receipt?.gasUsed ?? null })}`);
  return receipt;
}

export async function mine(rpc: Rpc, blocks: number): Promise<void> {
  if (blocks > 0) await rpc("anvil_mine", ["0x" + blocks.toString(16)]);
}

/** Read every log of `filter` from `from` to `to` in pages of `page` blocks, as a light client would. */
export async function getLogsPaged(rpc: Rpc, filter: Record<string, unknown>, from: number, to: number, page = 500): Promise<{ logs: any[]; pages: number }> {
  const logs: any[] = [];
  let pages = 0;
  for (let a = from; a <= to; a += page) {
    const b = Math.min(a + page - 1, to);
    logs.push(...(await rpc("eth_getLogs", [{ ...filter, fromBlock: "0x" + a.toString(16), toBlock: "0x" + b.toString(16) }])));
    pages++;
  }
  return { logs, pages };
}

/** Tiny seeded PRNG so the block gaps are the same on every run. */
export function prng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}
