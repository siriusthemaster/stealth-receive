import test from "node:test";
import assert from "node:assert/strict";
import { guardStorage, safeIndexedDB, safeLocalStorage } from "../src/index.ts";
import { createStealthWalletKit } from "../src/pq/index.ts";

test("safeLocalStorage: falls back cleanly when globalThis.localStorage getter throws SecurityError", () => {
  const origDesc = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    get() {
      throw new DOMException("The operation is insecure.", "SecurityError");
    },
  });
  try {
    const store = safeLocalStorage();
    assert.equal(store.isUsingFallback(), true);
    assert.equal(store.getItem("k"), null);
    store.setItem("k", "v1");
    assert.equal(store.getItem("k"), "v1");
    store.removeItem("k");
    assert.equal(store.getItem("k"), null);
  } finally {
    if (origDesc) Object.defineProperty(globalThis, "localStorage", origDesc);
    else delete (globalThis as Record<string, unknown>).localStorage;
  }
});

test("safeLocalStorage: falls back cleanly when backing getItem/setItem/removeItem throw QuotaExceededError", () => {
  const throwingStorage = {
    getItem() {
      throw new Error("SecurityError: blocked");
    },
    setItem() {
      throw new Error("QuotaExceededError");
    },
    removeItem() {
      throw new Error("SecurityError: blocked");
    },
  };
  const store = safeLocalStorage(throwingStorage);
  store.setItem("cursor", "12345");
  assert.equal(store.isUsingFallback(), true);
  assert.equal(store.getItem("cursor"), "12345");
  store.removeItem("cursor");
  assert.equal(store.getItem("cursor"), null);
});

test("safeIndexedDB: falls back cleanly when globalThis.indexedDB getter throws SecurityError", async () => {
  const origDesc = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
  Object.defineProperty(globalThis, "indexedDB", {
    configurable: true,
    get() {
      throw new Error("SecurityError: indexedDB disabled in private browsing");
    },
  });
  try {
    const store = safeIndexedDB();
    await store.set("a", "hello");
    assert.equal(store.isUsingFallback(), true);
    assert.equal(await store.get("a"), "hello");
    await store.delete("a");
    assert.equal(await store.get("a"), null);
  } finally {
    if (origDesc) Object.defineProperty(globalThis, "indexedDB", origDesc);
    else delete (globalThis as Record<string, unknown>).indexedDB;
  }
});

test("safeIndexedDB: falls back cleanly when indexedDB.open() throws or emits onerror", async () => {
  const throwingFactory = {
    open() {
      throw new Error("InvalidStateError: A mutation operation was attempted on a database that did not allow mutations.");
    },
  };
  const s1 = safeIndexedDB({ factory: throwingFactory });
  await s1.set("x", "1");
  assert.equal(s1.isUsingFallback(), true);
  assert.equal(await s1.get("x"), "1");

  const failingOpenFactory = {
    open() {
      const req: any = { result: null, error: new Error("blocked"), onsuccess: null, onerror: null, onupgradeneeded: null };
      queueMicrotask(() => req.onerror?.({}));
      return req;
    },
  };
  const s2 = safeIndexedDB({ factory: failingOpenFactory });
  await s2.set("y", "2");
  assert.equal(s2.isUsingFallback(), true);
  assert.equal(await s2.get("y"), "2");
});

test("guardStorage + createStealthWalletKit: survives throwing KitStorage via in-memory fallback", async () => {
  const brokenKitStorage = {
    async get(): Promise<string | null> {
      throw new Error("SecurityError: storage denied");
    },
    async set(): Promise<void> {
      throw new Error("SecurityError: storage denied");
    },
  };

  const guarded = guardStorage(brokenKitStorage);
  await guarded.set("k1", "val1");
  assert.equal(guarded.isUsingFallback(), true);
  assert.equal(await guarded.get("k1"), "val1");

  const kit = createStealthWalletKit({
    account: "0x1111111111111111111111111111111111111111",
    chainId: 1,
    provider: {
      async request({ method }) {
        if (method === "eth_chainId") return "0x1";
        if (method === "eth_blockNumber") return "0x10";
        if (method === "eth_getLogs") return [];
        throw new Error(`unexpected ${method}`);
      },
    },
    storage: brokenKitStorage,
  });

  // payments() must not crash even though brokenKitStorage throws on get()
  assert.deepEqual(await kit.payments(), []);
});
