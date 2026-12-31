import test from "node:test";
import assert from "node:assert/strict";
import { guardStorage, safeIndexedDB, safeLocalStorage } from "../src/index.ts";
import { createStealthWalletKit } from "../src/pq/index.ts";

/** A sync store that still reads when it is full, as localStorage does over quota. */
function quotaStore(seed: Record<string, string>) {
  const m = new Map(Object.entries(seed));
  const state = { full: false, readsFail: false };
  const read = (k: string): string | null => {
    if (state.readsFail) throw new Error("SecurityError");
    return m.get(k) ?? null;
  };
  const write = (k: string, v: string): void => {
    if (state.full) throw new Error("QuotaExceededError");
    m.set(k, v);
  };
  const remove = (k: string): void => {
    if (state.full) throw new Error("InvalidStateError");
    m.delete(k);
  };
  return {
    m,
    state,
    sync: { getItem: read, setItem: write, removeItem: remove },
    async: { get: read, set: write, delete: remove },
  };
}

/** Minimal IndexedDB: a write is applied at commit, and `failCommit` aborts after the request succeeded (quota). */
function fakeIdb(seed: Record<string, string>) {
  const m = new Map(Object.entries(seed));
  const state = { failCommit: false };
  const factory = {
    open() {
      const db = {
        objectStoreNames: { contains: () => true },
        createObjectStore: () => undefined,
        transaction() {
          const tx: any = { oncomplete: null, onabort: null };
          const run = (apply: () => unknown, isWrite: boolean) => {
            const req: any = { result: undefined, error: null, onsuccess: null, onerror: null };
            setTimeout(() => {
              if (!isWrite) req.result = apply();
              req.onsuccess?.({});
              setTimeout(() => {
                if (isWrite && state.failCommit) return tx.onabort?.({});
                if (isWrite) apply();
                tx.oncomplete?.({});
              }, 1);
            }, 0);
            return req;
          };
          tx.objectStore = () => ({
            get: (k: string) => run(() => m.get(k), false),
            put: (v: string, k: string) => run(() => m.set(k, v), true),
            delete: (k: string) => run(() => m.delete(k), true),
          });
          return tx;
        },
      };
      const req: any = { result: db, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
      queueMicrotask(() => req.onsuccess?.({}));
      return req;
    },
  };
  return { m, state, factory };
}

test("safeLocalStorage: a failed write does not hide values already saved", () => {
  const q = quotaStore({ saved: "old", other: "kept", gone: "x" });
  const s = safeLocalStorage(q.sync);
  q.state.full = true;
  s.setItem("saved", "new");
  s.removeItem("gone");
  assert.equal(s.isUsingFallback(), true);
  assert.equal(s.getItem("other"), "kept");
  assert.equal(s.getItem("saved"), "new", "the newer session value wins over the stale saved one");
  assert.equal(s.getItem("gone"), null, "a removed key stays removed when the store refused the removal");
});

test("guardStorage: a failed write does not hide values already saved", async () => {
  const q = quotaStore({ saved: "old", other: "kept", gone: "x" });
  const s = guardStorage(q.async);
  q.state.full = true;
  await s.set("saved", "new");
  await s.delete("gone");
  assert.equal(await s.get("other"), "kept");
  assert.equal(await s.get("saved"), "new");
  assert.equal(await s.get("gone"), null);
});

test("guards: a value read before the store went away is still served", async () => {
  const a = quotaStore({ k: "v" });
  const local = safeLocalStorage(a.sync);
  assert.equal(local.getItem("k"), "v");
  a.state.readsFail = true;
  assert.equal(local.getItem("k"), "v");

  const b = quotaStore({ k: "v" });
  const guarded = guardStorage(b.async);
  assert.equal(await guarded.get("k"), "v");
  b.state.readsFail = true;
  assert.equal(await guarded.get("k"), "v");
});

test("guards: nothing is written after the first failure, so a cursor is never saved without its payments", async () => {
  const q = quotaStore({});
  const s = guardStorage(q.async);
  q.state.full = true;
  await s.set("payments", "[1]");
  q.state.full = false;
  await s.set("cursor", "100");
  assert.equal(q.m.has("cursor"), false);
  assert.equal(await s.get("cursor"), "100");
});

test("safeIndexedDB: a write whose transaction aborts at commit is a failed write", async () => {
  const idb = fakeIdb({ other: "kept" });
  const s = safeIndexedDB({ factory: idb.factory });
  idb.state.failCommit = true;
  await s.set("payments", "[1]");
  assert.equal(s.isUsingFallback(), true, "set() must not resolve as saved before the commit");
  idb.state.failCommit = false;
  await s.set("cursor", "100");
  assert.equal(idb.m.has("cursor"), false, "cursor saved without its payments: they would be skipped after a reload");
  assert.equal(await s.get("payments"), "[1]");
  assert.equal(await s.get("other"), "kept");
});

test("safeIndexedDB: a committed write is saved and readable by a new instance", async () => {
  const idb = fakeIdb({});
  const s = safeIndexedDB({ factory: idb.factory });
  await s.set("k", "v");
  assert.equal(s.isUsingFallback(), false);
  assert.equal(idb.m.get("k"), "v");
  assert.equal(await safeIndexedDB({ factory: idb.factory }).get("k"), "v");
  await s.delete("k");
  assert.equal(await s.get("k"), null);
});

test("wallet kit: payments saved earlier stay visible when a later write hits the quota", async () => {
  const account = "0x1111111111111111111111111111111111111111";
  const saved = JSON.stringify([{ schemeId: 3, stealthAddress: "0x" + "22".repeat(20), amountWei: "5", blockNumber: 7 }]);
  const q = quotaStore({ [`eph-stealth-kit:v1:${account}:c1:s1,3:adefault:payments`]: saved });
  let chain = "0xa";
  const kit = createStealthWalletKit({
    account,
    startBlock: 0,
    storage: q.async,
    provider: {
      async request({ method }: { method: string }) {
        if (method === "eth_chainId") return chain;
        if (method === "eth_blockNumber") return "0x10";
        if (method === "eth_getLogs") return [];
        throw new Error(`unexpected ${method}`);
      },
    },
  });
  kit.unlock(("0x" + "11".repeat(64) + "1b") as `0x${string}`);
  q.state.full = true;
  await kit.sync(); // another chain: its writes fail
  chain = "0x1";
  assert.equal((await kit.payments()).length, 1);
});
