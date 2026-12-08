/**
 * Drop-in ERC-8441 scheme 3 receive for a wallet: the one-day integration.
 *
 * The wallet keeps every signature. This module only reads the chain (eth_blockNumber, eth_getLogs,
 * eth_getBalance, eth_getCode, eth_estimateGas, eth_gasPrice) and returns unsigned transactions.
 *
 *   const kit = createStealthWalletKit({ provider, storage, account, startBlock });
 *   const sig = await wallet.signMessage(kit.keyRequest().message);   // the user signs once
 *   const { metaUri, registerTx } = kit.unlock(sig);                  // registerTx: the wallet sends it once
 *   const { newPayments } = await kit.sync();                         // call on open and on a timer
 *   const sweep = await kit.prepareSweep(newPayments[0]);             // the wallet signs sweep.tx with sweep.privateKey
 *   kit.lock();                                                       // zero-fills the keys
 *
 * Storage holds public data only (scan cursor and found payments), never a key.
 */
import { buildCommitKeysTx } from '../commitments.js';
import { checkRecipientPoisoning, getCodeFromProvider, type Eip1193Like, type PoisoningCheck } from '../poisoning.js';
import { isRangeTooLargeError } from '../scanpaylink.js';
import { REGISTRY, SCHEME_ID } from './constants.js';
import { encodeRegisterKeys } from './contracts.js';
import { fromHex, type Hex } from './bytes.js';
import { StealthError } from './errors.js';
import type { Receiver } from './receiver.js';
import { honestPqLabel, type PqReceiveLabel } from './receive-flow.js';
import {
  KEY_DERIVATION_MESSAGE,
  createPqReceiver,
  generatePqKeys,
  pqAnnouncementLogFilter,
  preparePqPayment,
  scanPqLogs,
  type PqLog,
  type PqPayment,
  type PreparedPqPayment,
} from './sdk.js';

export type KitStorage = {
  get(key: string): string | null | undefined | Promise<string | null | undefined>;
  set(key: string, value: string): void | Promise<void>;
};

/** In-memory storage, for tests and for wallets that keep their own state. */
export function memoryStorage(): KitStorage & { dump(): Record<string, string> } {
  const m = new Map<string, string>();

  return { get: (k) => m.get(k) ?? null, set: (k, v) => void m.set(k, v), dump: () => Object.fromEntries(m) };
}

export type StealthWalletKitOptions = {
  provider: Eip1193Like;
  storage: KitStorage;
  /** The wallet account the stealth keys belong to. Namespaces storage and is the default sweep destination. */
  account: string;
  /** First block to scan, for example the block of the user's registerKeys. */
  startBlock: number;
  /** Blocks per eth_getLogs page, halved when the node refuses a range. Default 5000. */
  pageSize?: number;
  announcer?: string;
  /**
   * An ERC-8441 section 4 commitments contract. When set, unlock also returns `commitTx` (about 160k gas)
   * next to `registerTx` (registerKeys of the full 1250 bytes, about 4.56M gas under Glamsterdam).
   */
  commitmentsRegistry?: string;
  /** Storage key prefix. Default `eph-stealth-kit:v1`. */
  storagePrefix?: string;
};

/** A found payment as stored: public data only. */
export type KitPayment = Omit<PqPayment, 'stealthPrivateKey' | 'amountWei'> & { amountWei: string | null };

export type SyncResult = { newPayments: KitPayment[]; scannedFrom: number; scannedTo: number; pages: number; label: PqReceiveLabel };

export type PreparedSweep = {
  /** The one-time key for `tx.from`. Secret: import into the wallet's signer for this one transaction, then drop. */
  privateKey: Hex;
  tx: { from: Hex; to: string; value: Hex; gas: Hex; maxFeePerGas: Hex; maxPriorityFeePerGas: Hex; type: '0x2' };
  /** The destination's EIP-7702 poisoning check. A non-null `warning` means: show it and ask again. */
  destination: PoisoningCheck;
  label: PqReceiveLabel;
};

export type StealthWalletKit = {
  readonly locked: boolean;
  /** The message the wallet asks the user to sign to derive the stealth keys. Same message every time. */
  keyRequest(): { message: string };
  /** Derive the keys from the user's signature and open the receiver. Returns what the UI shows and the one-time registration tx. */
  unlock(signature: string): {
    metaAddress: Hex;
    metaUri: string;
    registerTx: { to: string; value: '0x0'; data: Hex };
    commitTx: { to: string; value: string; data: string } | null;
  };
  /** Scan new blocks for payments, resume from the stored cursor, store and return what is new. */
  sync(opts?: { toBlock?: number }): Promise<SyncResult>;
  /** Every payment found so far, from storage. */
  payments(): Promise<KitPayment[]>;
  /** Pay someone's stealth meta-address: two unsigned transactions, send then announce. Needs no keys. */
  prepareSend(opts: { metaAddress: string; amountWei: bigint }): PreparedPqPayment;
  /** Move a received payment to `to` (default: the wallet account). Reads balance, fee and gas; returns an unsigned tx and its key. */
  prepareSweep(payment: { stealthAddress: string; blockNumber?: number | null }, opts?: { to?: string; maxFeePerGas?: bigint; maxPriorityFeePerGas?: bigint }): Promise<PreparedSweep>;
  /** Zero-fill the keys. sync and prepareSweep throw until unlock is called again. */
  lock(): void;
};

const num = (v: unknown): number => Number(BigInt(String(v)));
const q = (v: bigint): Hex => `0x${v.toString(16)}`;

export function createStealthWalletKit(opts: StealthWalletKitOptions): StealthWalletKit {
  const { provider, storage } = opts;
  const account = opts.account.toLowerCase();
  const prefix = `${opts.storagePrefix ?? 'eph-stealth-kit:v1'}:${account}`;
  const keyCursor = `${prefix}:cursor`;
  const keyPayments = `${prefix}:payments`;
  const keyPage = `${prefix}:page`;
  let receiver: Receiver | null = null;

  const rpc = (method: string, params: unknown[] = []): Promise<unknown> => provider.request({ method, params });
  const live = (): Receiver => {
    if (receiver === null || receiver.closed) throw new StealthError('invalid-key', 'wallet kit is locked: call unlock(signature) first');

    return receiver;
  };
  const readPayments = async (): Promise<KitPayment[]> => JSON.parse((await storage.get(keyPayments)) ?? '[]') as KitPayment[];

  return {
    get locked() {
      return receiver === null || receiver.closed;
    },
    keyRequest: () => ({ message: KEY_DERIVATION_MESSAGE }),
    unlock(signature) {
      const keys = generatePqKeys({ signature });

      receiver?.close();
      receiver = createPqReceiver(keys);

      return {
        metaAddress: keys.metaAddress,
        metaUri: keys.metaUri,
        registerTx: { to: REGISTRY, value: '0x0', data: encodeRegisterKeys(fromHex(keys.metaAddress), SCHEME_ID) },
        commitTx: opts.commitmentsRegistry === undefined ? null : buildCommitKeysTx({ registry: opts.commitmentsRegistry, meta: keys.metaAddress }),
      };
    },
    async sync(o = {}) {
      const r = live();
      const head = o.toBlock ?? num(await rpc('eth_blockNumber'));
      const stored = await storage.get(keyCursor);
      const from = stored != null ? Number(stored) : opts.startBlock;
      let page = Number((await storage.get(keyPage)) ?? opts.pageSize ?? 5000);
      const known = await readPayments();
      const seen = new Set(known.map((p) => p.stealthAddress.toLowerCase()));
      const fresh: KitPayment[] = [];
      let at = from;
      let pages = 0;

      while (at <= head) {
        const to = Math.min(head, at + page - 1);
        let logs: PqLog[];

        try {
          logs = (await rpc('eth_getLogs', [pqAnnouncementLogFilter({ fromBlock: at, toBlock: to, announcer: opts.announcer })])) as PqLog[];
        } catch (e) {
          if (isRangeTooLargeError(e) && page > 1) {
            page = Math.max(1, Math.floor(page / 2));
            await storage.set(keyPage, String(page));
            continue;
          }
          throw e;
        }

        pages++;
        for (const p of scanPqLogs(logs, r)) {
          if (seen.has(p.stealthAddress.toLowerCase())) continue;
          seen.add(p.stealthAddress.toLowerCase());
          fresh.push({ ...p, amountWei: p.amountWei === null ? null : p.amountWei.toString() });
        }
        at = to + 1;
        // Persist after every page, so a crash or a closed tab resumes here.
        await storage.set(keyPayments, JSON.stringify([...known, ...fresh]));
        await storage.set(keyCursor, String(at));
      }

      return { newPayments: fresh, scannedFrom: from, scannedTo: head, pages, label: honestPqLabel(SCHEME_ID) };
    },
    payments: readPayments,
    prepareSend: ({ metaAddress, amountWei }) => preparePqPayment({ metaAddress, amountWei }),
    async prepareSweep(payment, o = {}) {
      const r = live();
      const to = (o.to ?? account).toLowerCase();
      const destination = await checkRecipientPoisoning(to, getCodeFromProvider(provider));
      // Re-derive the key from the announcement on chain: storage is not trusted with key material.
      // One block only: wide ranges are refused by most public nodes.
      const address = payment.stealthAddress.toLowerCase();
      const block = payment.blockNumber ?? (await readPayments()).find((p) => p.stealthAddress.toLowerCase() === address)?.blockNumber ?? null;

      if (block === null || block === undefined) throw new StealthError('key-mismatch', 'unknown payment: sync first, or pass its blockNumber');
      const filter = pqAnnouncementLogFilter({ fromBlock: block, toBlock: block, announcer: opts.announcer });
      const logs = (await rpc('eth_getLogs', [{ ...filter, topics: [...filter.topics, `0x${payment.stealthAddress.toLowerCase().slice(2).padStart(64, '0')}`] }])) as PqLog[];
      const match = scanPqLogs(logs, r, { withKeys: true }).find((p) => p.stealthAddress.toLowerCase() === address);

      if (match?.stealthPrivateKey === undefined) throw new StealthError('key-mismatch', 'no announcement for this address belongs to these keys');

      const from = match.stealthAddress;
      const balance = BigInt(String(await rpc('eth_getBalance', [from, 'latest'])));
      const gasPrice = BigInt(String(await rpc('eth_gasPrice')));
      const maxFee = o.maxFeePerGas ?? gasPrice * 2n;
      const tip = o.maxPriorityFeePerGas ?? (gasPrice / 10n > 0n ? gasPrice / 10n : 1n);
      // Never assume 21000: after Glamsterdam a first payment to a fresh address costs far more.
      const gas = BigInt(String(await rpc('eth_estimateGas', [{ from, to, value: '0x1' }])));
      const value = balance - gas * maxFee;

      if (value <= 0n) throw new StealthError('invalid-length', `balance ${balance} does not cover the fee ${gas * maxFee}`);

      return {
        privateKey: match.stealthPrivateKey,
        tx: { from, to, value: q(value), gas: q(gas), maxFeePerGas: q(maxFee), maxPriorityFeePerGas: q(tip), type: '0x2' },
        destination,
        label: honestPqLabel(SCHEME_ID),
      };
    },
    lock() {
      receiver?.close();
      receiver = null;
    },
  };
}
