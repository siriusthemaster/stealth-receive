/**
 * Test helper: replaces every browser and Node side channel a wallet could use to leak or persist an
 * address (fetch, XMLHttpRequest, navigator.sendBeacon, WebSocket, localStorage, sessionStorage,
 * IndexedDB and the clipboard) with counting stubs. A test runs the code under check inside
 * `withIoSentinel` and asserts every counter is 0.
 */
export type IoCounts = {
  fetch: number;
  xhr: number;
  beacon: number;
  websocket: number;
  storageWrites: number;
  indexedDB: number;
  clipboard: number;
};

export type IoSentinel = { counts: IoCounts; total(): number; restore(): void };

const KEYS = [
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "localStorage",
  "sessionStorage",
  "indexedDB",
  "navigator",
] as const;

function countingStorage(counts: IoCounts) {
  const data = new Map<string, string>();
  return {
    get length() {
      return data.size;
    },
    key: (i: number) => [...data.keys()][i] ?? null,
    getItem: (k: string) => data.get(k) ?? null,
    setItem: (k: string, v: string) => {
      counts.storageWrites++;
      data.set(k, String(v));
    },
    removeItem: (k: string) => {
      counts.storageWrites++;
      data.delete(k);
    },
    clear: () => {
      counts.storageWrites++;
      data.clear();
    },
  };
}

export function installIoSentinel(): IoSentinel {
  const counts: IoCounts = { fetch: 0, xhr: 0, beacon: 0, websocket: 0, storageWrites: 0, indexedDB: 0, clipboard: 0 };
  const g = globalThis as Record<string, unknown>;
  const saved = KEYS.map((k) => [k, Object.getOwnPropertyDescriptor(globalThis, k)] as const);
  const set = (k: string, value: unknown) =>
    Object.defineProperty(globalThis, k, { value, configurable: true, writable: true, enumerable: false });

  set("fetch", (..._args: unknown[]) => {
    counts.fetch++;
    return Promise.reject(new Error("io-sentinel: fetch blocked"));
  });
  set(
    "XMLHttpRequest",
    class {
      constructor() {
        counts.xhr++;
      }
      open() {}
      send() {}
    },
  );
  set(
    "WebSocket",
    class {
      constructor() {
        counts.websocket++;
      }
      send() {}
      close() {}
    },
  );
  set("localStorage", countingStorage(counts));
  set("sessionStorage", countingStorage(counts));
  set("indexedDB", {
    open: () => {
      counts.indexedDB++;
      return {};
    },
    deleteDatabase: () => {
      counts.indexedDB++;
      return {};
    },
  });
  set("navigator", {
    userAgent: "io-sentinel",
    sendBeacon: () => {
      counts.beacon++;
      return false;
    },
    clipboard: {
      writeText: () => {
        counts.clipboard++;
        return Promise.resolve();
      },
      write: () => {
        counts.clipboard++;
        return Promise.resolve();
      },
    },
  });

  return {
    counts,
    total: () => Object.values(counts).reduce((a, b) => a + b, 0),
    restore: () => {
      for (const [k, d] of saved) {
        if (d === undefined) delete g[k];
        else Object.defineProperty(globalThis, k, d);
      }
    },
  };
}

/** Run `fn` with the sentinel installed; always restores the real globals. */
export async function withIoSentinel<T>(fn: () => T | Promise<T>): Promise<{ result: T; counts: IoCounts; total: number }> {
  const s = installIoSentinel();
  try {
    const result = await fn();
    return { result, counts: { ...s.counts }, total: s.total() };
  } finally {
    s.restore();
  }
}

/** One injected side effect per channel, for the self-test that proves the sentinel catches it. */
export const INJECTIONS: ReadonlyArray<readonly [string, () => void]> = [
  ["fetch", () => void (globalThis.fetch as (u: string) => Promise<unknown>)("https://example.invalid/").catch(() => {})],
  ["XMLHttpRequest", () => void new (globalThis as unknown as { XMLHttpRequest: new () => unknown }).XMLHttpRequest()],
  ["sendBeacon", () => void (globalThis as unknown as { navigator: { sendBeacon(u: string): boolean } }).navigator.sendBeacon("https://example.invalid/")],
  ["WebSocket", () => void new (globalThis as unknown as { WebSocket: new (u: string) => unknown }).WebSocket("wss://example.invalid/")],
  ["localStorage", () => (globalThis as unknown as { localStorage: Storage }).localStorage.setItem("k", "v")],
  ["sessionStorage", () => (globalThis as unknown as { sessionStorage: Storage }).sessionStorage.setItem("k", "v")],
  ["indexedDB", () => void (globalThis as unknown as { indexedDB: { open(n: string): unknown } }).indexedDB.open("db")],
  ["clipboard", () => void (globalThis as unknown as { navigator: { clipboard: { writeText(t: string): Promise<void> } } }).navigator.clipboard.writeText("0x")],
];
