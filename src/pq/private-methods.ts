/**
 * 5-line EIP-1193 private-methods adapter for custom wallets.
 *
 * Wraps any EIP-1193 provider so a wallet can expose `wallet_stealth*` RPC methods backed by
 * `createStealthWalletKit` while forwarding all standard `eth_*` requests untouched.
 *
 *   const privateProvider = attachPrivateMethods(provider, {
 *     account, startBlock,
 *     signMessage: (msg) => wallet.signMessage(account, msg),
 *   });
 *   const { metaUri } = await privateProvider.request({ method: 'wallet_stealthUnlock' });
 *
 * Security boundary: one-time stealth private keys are never returned over `request()`.
 * `wallet_stealthPrepareSweep` strips `privateKey`, and `wallet_stealthSweep` hands it only to
 * the wallet's own `sendSweep` callback.
 */
import type { Eip1193Like, PoisoningCheck } from '../poisoning.js';
import type { Hex } from './bytes.js';
import { SCHEME_ID } from './constants.js';
import { honestPqLabel, type PqReceiveLabel } from './receive-flow.js';
import {
  createStealthWalletKit,
  memoryStorage,
  type KitPayment,
  type KitStorage,
  type KitUnlock,
  type PreparedSweep,
  type StealthWalletKit,
  type StealthWalletKitOptions,
  type SyncResult,
} from './wallet-kit.js';
import type { ClassicKeyInput, PreparedHybridPayment } from './hybrid.js';

export const PRIVATE_WALLET_METHODS = [
  'wallet_stealthUnlock',
  'wallet_stealthReceiveAddress',
  'wallet_stealthSync',
  'wallet_stealthPayments',
  'wallet_stealthPrepareSend',
  'wallet_stealthPrepareSweep',
  'wallet_stealthSweep',
  'wallet_stealthLock',
] as const;

export type PrivateWalletMethod = (typeof PRIVATE_WALLET_METHODS)[number];

/** EIP-1193 / JSON-RPC style error thrown by private wallet methods. */
export class PrivateMethodRpcError extends Error {
  readonly code: number;

  constructor(code: number, message: string) {
    super(message);
    this.name = 'PrivateMethodRpcError';
    this.code = code;
  }
}

export type PrivateMethodsOptions = Omit<StealthWalletKitOptions, 'provider' | 'storage'> & {
  /** Public state storage (cursor and found payments). Defaults to in-memory storage. */
  storage?: KitStorage;
  /** Wallet-controlled deterministic signer for the fixed key-derivation message. */
  signMessage: (message: string) => Promise<string>;
  /**
   * Optional wallet-internal sweep signer. Receives the one-time `PreparedSweep` (including
   * `privateKey`) inside the wallet's trust boundary, signs & broadcasts it, and returns the tx hash.
   */
  sendSweep?: (sweep: PreparedSweep) => Promise<string>;
  /** Block `wallet_stealthSweep` when the destination fails EIP-7702 poisoning checks. Default `true`. */
  blockPoisonedSweep?: boolean;
};

export type PrivateUnlockResult = KitUnlock & { label: PqReceiveLabel };

export type PrivateReceiveAddressResult = {
  metaAddress: Hex;
  metaUri: string;
  classicMetaAddress: string | null;
  label: PqReceiveLabel;
};

export type PrivateSyncResult = SyncResult & { label: PqReceiveLabel };

/** Public-only view of a prepared sweep: never carries `privateKey`. */
export type SafePreparedSweep = Omit<PreparedSweep, 'privateKey'>;

export type PrivateSweepResult = {
  txHash: string;
  from: Hex;
  to: string;
  value: Hex;
  destination: PoisoningCheck;
  label: PqReceiveLabel;
  schemeId: 1 | 3;
};

export type PrivateMethodsProvider = Eip1193Like & {
  readonly kit: StealthWalletKit;
  readonly methods: readonly PrivateWalletMethod[];
};

const firstParam = (params: unknown[] | undefined): Record<string, unknown> => {
  if (!params || params.length === 0 || params[0] === undefined || params[0] === null) return {};
  if (typeof params[0] !== 'object' || Array.isArray(params[0])) {
    throw new PrivateMethodRpcError(-32602, 'params[0] must be an object');
  }
  return params[0] as Record<string, unknown>;
};

const parseAmountWei = (value: unknown, field = 'amountWei'): bigint => {
  if (typeof value === 'bigint') {
    if (value < 0n) throw new PrivateMethodRpcError(-32602, `${field} must be non-negative`);
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new PrivateMethodRpcError(-32602, `${field} must be a non-negative safe integer`);
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && value.trim().length > 0) {
    try {
      const parsed = BigInt(value.trim());
      if (parsed < 0n) throw new PrivateMethodRpcError(-32602, `${field} must be non-negative`);
      return parsed;
    } catch (err) {
      if (err instanceof PrivateMethodRpcError) throw err;
    }
  }
  throw new PrivateMethodRpcError(-32602, `${field} must be a bigint, non-negative integer, or numeric string`);
};

const parseOptionalBigInt = (value: unknown, field: string): bigint | undefined =>
  value === undefined || value === null ? undefined : parseAmountWei(value, field);

export function attachPrivateMethods(provider: Eip1193Like, opts: PrivateMethodsOptions): PrivateMethodsProvider {
  const { signMessage, sendSweep, blockPoisonedSweep = true, storage = memoryStorage(), ...kitOpts } = opts;
  const kit = createStealthWalletKit({ ...kitOpts, provider, storage });
  let unlocked: KitUnlock | null = null;

  const request = async (args: { method: string; params?: unknown[] }): Promise<unknown> => {
    const { method, params } = args;

    switch (method) {
      case 'wallet_stealthUnlock': {
        const p = firstParam(params);
        const sig = await signMessage(kit.keyRequest().message);
        const unlockOpts: { classicKeys?: ClassicKeyInput; registeredMetaAddress?: string } = {};
        if (p.classicKeys !== undefined) unlockOpts.classicKeys = p.classicKeys as ClassicKeyInput;
        if (typeof p.registeredMetaAddress === 'string') unlockOpts.registeredMetaAddress = p.registeredMetaAddress;
        unlocked = kit.unlock(sig, unlockOpts);
        return { ...unlocked, label: honestPqLabel(kitOpts.schemes && !kitOpts.schemes.includes(3) ? 1 : SCHEME_ID) } satisfies PrivateUnlockResult;
      }

      case 'wallet_stealthReceiveAddress': {
        if (kit.locked || unlocked === null) {
          throw new PrivateMethodRpcError(-32000, 'wallet stealth keys are locked: call wallet_stealthUnlock first');
        }
        return {
          metaAddress: unlocked.metaAddress,
          metaUri: unlocked.metaUri,
          classicMetaAddress: unlocked.classicMetaAddress,
          label: honestPqLabel(kitOpts.schemes && !kitOpts.schemes.includes(3) ? 1 : SCHEME_ID),
        } satisfies PrivateReceiveAddressResult;
      }

      case 'wallet_stealthSync': {
        const p = firstParam(params);
        const toBlock = typeof p.toBlock === 'number' ? p.toBlock : undefined;
        const result = await kit.sync(toBlock !== undefined ? { toBlock } : undefined);
        return { ...result, label: honestPqLabel(kitOpts.schemes && !kitOpts.schemes.includes(3) ? 1 : SCHEME_ID) } satisfies PrivateSyncResult;
      }

      case 'wallet_stealthPayments': {
        const list: KitPayment[] = await kit.payments();
        return list;
      }

      case 'wallet_stealthPrepareSend': {
        const p = firstParam(params);
        const amountWei = parseAmountWei(p.amountWei);
        if (typeof p.metaAddress === 'string' && p.metaAddress.length > 0) {
          const prepared: PreparedHybridPayment = kit.prepareSend({ metaAddress: p.metaAddress, amountWei });
          return prepared;
        }
        if (typeof p.registrant === 'string' && p.registrant.length > 0) {
          return await kit.prepareSendTo({ registrant: p.registrant, amountWei });
        }
        throw new PrivateMethodRpcError(-32602, 'wallet_stealthPrepareSend requires metaAddress or registrant');
      }

      case 'wallet_stealthPrepareSweep': {
        const p = firstParam(params);
        if (typeof p.stealthAddress !== 'string' || p.stealthAddress.length === 0) {
          throw new PrivateMethodRpcError(-32602, 'wallet_stealthPrepareSweep requires stealthAddress');
        }
        const blockNumber = typeof p.blockNumber === 'number' ? p.blockNumber : undefined;
        const sweep = await kit.prepareSweep(
          { stealthAddress: p.stealthAddress, ...(blockNumber !== undefined ? { blockNumber } : {}) },
          {
            ...(typeof p.to === 'string' ? { to: p.to } : {}),
            ...(p.maxFeePerGas !== undefined ? { maxFeePerGas: parseOptionalBigInt(p.maxFeePerGas, 'maxFeePerGas') } : {}),
            ...(p.maxPriorityFeePerGas !== undefined
              ? { maxPriorityFeePerGas: parseOptionalBigInt(p.maxPriorityFeePerGas, 'maxPriorityFeePerGas') }
              : {}),
          },
        );
        // Never expose the one-time private key over EIP-1193 RPC.
        const { privateKey: _omitted, ...safe } = sweep;
        return safe satisfies SafePreparedSweep;
      }

      case 'wallet_stealthSweep': {
        if (!sendSweep) {
          throw new PrivateMethodRpcError(-32000, 'wallet_stealthSweep requires a sendSweep handler on attachPrivateMethods');
        }
        const p = firstParam(params);
        if (typeof p.stealthAddress !== 'string' || p.stealthAddress.length === 0) {
          throw new PrivateMethodRpcError(-32602, 'wallet_stealthSweep requires stealthAddress');
        }
        const blockNumber = typeof p.blockNumber === 'number' ? p.blockNumber : undefined;
        const sweep = await kit.prepareSweep(
          { stealthAddress: p.stealthAddress, ...(blockNumber !== undefined ? { blockNumber } : {}) },
          {
            ...(typeof p.to === 'string' ? { to: p.to } : {}),
            ...(p.maxFeePerGas !== undefined ? { maxFeePerGas: parseOptionalBigInt(p.maxFeePerGas, 'maxFeePerGas') } : {}),
            ...(p.maxPriorityFeePerGas !== undefined
              ? { maxPriorityFeePerGas: parseOptionalBigInt(p.maxPriorityFeePerGas, 'maxPriorityFeePerGas') }
              : {}),
          },
        );
        if (blockPoisonedSweep && sweep.destination.warning && p.allowPoisonedDestination !== true) {
          throw new PrivateMethodRpcError(-32000, `sweep blocked: ${sweep.destination.warning}`);
        }
        const txHash = await sendSweep(sweep);
        return {
          txHash,
          from: sweep.tx.from,
          to: sweep.tx.to,
          value: sweep.tx.value,
          destination: sweep.destination,
          label: sweep.label,
          schemeId: sweep.schemeId,
        } satisfies PrivateSweepResult;
      }

      case 'wallet_stealthLock': {
        kit.lock();
        unlocked = null;
        return { locked: true };
      }

      default:
        return provider.request(args);
    }
  };

  return { request, kit, methods: PRIVATE_WALLET_METHODS };
}
