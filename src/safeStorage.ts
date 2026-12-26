/**
 * Strict privacy-browser storage guards with transparent in-memory fallback
 * (modeled on z0r0z/tacit 177f56e).
 *
 * Privacy browsers, private/incognito windows, and sandboxed iframes frequently
 * throw SecurityError even on property access (`globalThis.localStorage` or
 * `globalThis.indexedDB`), or reject on `open()` / `setItem()`. These wrappers
 * catch every synchronous and asynchronous storage failure and transparently fall
 * back to an in-memory Map so scanning and rendering never crash.
 */

export type SyncStorageLike = {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
};

export type SafeSyncStorage = SyncStorageLike & {
  /** True once a storage access failed or no backing storage was available. */
  isUsingFallback(): boolean;
};

export type AsyncStorageLike = {
  get(key: string): string | null | undefined | Promise<string | null | undefined>;
  set(key: string, value: string): void | Promise<void>;
  delete?(key: string): void | Promise<void>;
};

export type SafeAsyncStorage = {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
  isUsingFallback(): boolean;
};

type MinimalIDBRequest<T = unknown> = {
  result: T;
  error: unknown;
  onsuccess: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
};

type MinimalIDBObjectStore = {
  get(key: string): MinimalIDBRequest<unknown>;
  put(value: unknown, key?: string): MinimalIDBRequest<unknown>;
  delete(key: string): MinimalIDBRequest<unknown>;
};

type MinimalIDBTransaction = {
  objectStore(name: string): MinimalIDBObjectStore;
};

type MinimalIDBDatabase = {
  objectStoreNames: { contains(name: string): boolean };
  createObjectStore(name: string): unknown;
  transaction(storeName: string, mode: "readonly" | "readwrite"): MinimalIDBTransaction;
};

type MinimalIDBOpenRequest = MinimalIDBRequest<MinimalIDBDatabase> & {
  onupgradeneeded: ((ev: unknown) => void) | null;
};

export type IndexedDBFactoryLike = {
  open(name: string, version?: number): MinimalIDBOpenRequest;
};

function readGlobalLocalStorage(): SyncStorageLike | null {
  try {
    const g = globalThis as { localStorage?: SyncStorageLike };
    const ls = g.localStorage;
    if (!ls || typeof ls.getItem !== "function" || typeof ls.setItem !== "function") return null;
    return ls;
  } catch {
    return null;
  }
}

function readGlobalIndexedDB(): IndexedDBFactoryLike | null {
  try {
    const g = globalThis as { indexedDB?: IndexedDBFactoryLike };
    const idb = g.indexedDB;
    if (!idb || typeof idb.open !== "function") return null;
    return idb;
  } catch {
    return null;
  }
}

/**
 * Wraps `localStorage` (or an explicit SyncStorageLike) in try/catch with an in-memory Map fallback.
 * Safe even when accessing `globalThis.localStorage` itself throws SecurityError.
 */
export function safeLocalStorage(backing?: SyncStorageLike | null): SafeSyncStorage {
  const mem = new Map<string, string>();
  let fallback = false;
  let target: SyncStorageLike | null = null;
  try {
    target = backing !== undefined ? backing : readGlobalLocalStorage();
  } catch {
    target = null;
  }
  if (!target) fallback = true;

  return {
    getItem(key: string): string | null {
      if (!fallback && target) {
        try {
          const v = target.getItem(key);
          if (v !== null) return v;
          return mem.get(key) ?? null;
        } catch {
          fallback = true;
        }
      }
      return mem.get(key) ?? null;
    },
    setItem(key: string, value: string): void {
      mem.set(key, value);
      if (!fallback && target) {
        try {
          target.setItem(key, value);
        } catch {
          fallback = true;
        }
      }
    },
    removeItem(key: string): void {
      mem.delete(key);
      if (!fallback && target) {
        try {
          target.removeItem(key);
        } catch {
          fallback = true;
        }
      }
    },
    isUsingFallback(): boolean {
      return fallback;
    },
  };
}

export type SafeIndexedDBOptions = {
  dbName?: string;
  storeName?: string;
  /** Optional explicit factory (for tests); defaults to guarded `globalThis.indexedDB`. */
  factory?: IndexedDBFactoryLike | null;
};

/**
 * Wraps `indexedDB` key-value access in try/catch with a transparent in-memory Map fallback.
 * Safe when `globalThis.indexedDB` throws SecurityError, is undefined, or fails `open()`/transactions.
 */
export function safeIndexedDB(opts: SafeIndexedDBOptions = {}): SafeAsyncStorage {
  const dbName = opts.dbName ?? "eph-stealth-receive";
  const storeName = opts.storeName ?? "kv";
  const mem = new Map<string, string>();
  let fallback = false;
  let dbPromise: Promise<MinimalIDBDatabase | null> | null = null;

  const openDb = (): Promise<MinimalIDBDatabase | null> => {
    if (fallback) return Promise.resolve(null);
    if (dbPromise) return dbPromise;
    dbPromise = new Promise<MinimalIDBDatabase | null>((resolve) => {
      try {
        const factory = opts.factory !== undefined ? opts.factory : readGlobalIndexedDB();
        if (!factory) {
          fallback = true;
          resolve(null);
          return;
        }
        const req = factory.open(dbName, 1);
        req.onupgradeneeded = () => {
          try {
            const db = req.result;
            if (!db.objectStoreNames.contains(storeName)) {
              db.createObjectStore(storeName);
            }
          } catch {
            fallback = true;
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => {
          fallback = true;
          resolve(null);
        };
      } catch {
        fallback = true;
        resolve(null);
      }
    });
    return dbPromise;
  };

  const runTx = async <T>(
    mode: "readonly" | "readwrite",
    op: (store: MinimalIDBObjectStore) => MinimalIDBRequest<T>,
  ): Promise<{ ok: true; value: T } | { ok: false }> => {
    const db = await openDb();
    if (!db) return { ok: false };
    return await new Promise<{ ok: true; value: T } | { ok: false }>((resolve) => {
      try {
        const tx = db.transaction(storeName, mode);
        const store = tx.objectStore(storeName);
        const req = op(store);
        req.onsuccess = () => resolve({ ok: true, value: req.result });
        req.onerror = () => {
          fallback = true;
          resolve({ ok: false });
        };
      } catch {
        fallback = true;
        resolve({ ok: false });
      }
    });
  };

  return {
    async get(key: string): Promise<string | null> {
      if (!fallback) {
        const res = await runTx("readonly", (s) => s.get(key));
        if (res.ok) {
          if (typeof res.value === "string") return res.value;
          return mem.get(key) ?? null;
        }
      }
      return mem.get(key) ?? null;
    },
    async set(key: string, value: string): Promise<void> {
      mem.set(key, value);
      if (!fallback) {
        await runTx("readwrite", (s) => s.put(value, key));
      }
    },
    async delete(key: string): Promise<void> {
      mem.delete(key);
      if (!fallback) {
        await runTx("readwrite", (s) => s.delete(key));
      }
    },
    isUsingFallback(): boolean {
      return fallback;
    },
  };
}

/**
 * Wraps any sync/async key-value storage (such as KitStorage) in try/catch with an in-memory Map fallback.
 */
export function guardStorage(storage: AsyncStorageLike): SafeAsyncStorage {
  const mem = new Map<string, string>();
  let fallback = false;
  return {
    async get(key: string): Promise<string | null> {
      if (!fallback) {
        try {
          const v = await storage.get(key);
          if (v !== null && v !== undefined) return v;
          return mem.get(key) ?? null;
        } catch {
          fallback = true;
        }
      }
      return mem.get(key) ?? null;
    },
    async set(key: string, value: string): Promise<void> {
      mem.set(key, value);
      if (!fallback) {
        try {
          await storage.set(key, value);
        } catch {
          fallback = true;
        }
      }
    },
    async delete(key: string): Promise<void> {
      mem.delete(key);
      if (!fallback && storage.delete) {
        try {
          await storage.delete(key);
        } catch {
          fallback = true;
        }
      }
    },
    isUsingFallback(): boolean {
      return fallback;
    },
  };
}
