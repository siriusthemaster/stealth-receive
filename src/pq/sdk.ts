/**
 * Wallet-facing layer for ERC-8441 scheme 3, in the hex-string style of the scheme-1 API.
 * The byte-level functions (`generateStealthAddress`, `createScanner`, ...) stay available beside it.
 */
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';
import { keccak_256 } from '@noble/hashes/sha3';

import { assertCommitmentMatches, fetchCommittedBytes, readCommitment, type Rpc } from '../commitments.js';
import { bytesToBigInt, bytesEqual, fromHex, toHex, utf8ToBytes, type Hex } from './bytes.js';
import { ANNOUNCEMENT_TOPIC, decodeAnnouncementLog, encodeAnnounce, nativeTransferMetadata } from './contracts.js';
import { ANNOUNCER, SCHEME_ID } from './constants.js';
import { CURVE_ORDER, publicKeyOf } from './curve.js';
import { safeLogNumber } from '../lognum.js';
export { safeLogNumber };
import { deriveKeys } from './derive.js';
import { StealthError } from './errors.js';
import { generateRandomKeys } from './keys.js';
import { decodeMetaAddress, metaAddressToUri, type MetaAddress } from './meta.js';
import { generateStealthAddress, type TestRandomness } from './sender.js';
import { bindScanner, scanAnnouncement, type Scanner } from './scanner.js';
import { stealthKeyFor } from './methods.js';
import { createReceiver, type Receiver } from './receiver.js';

type Bytes = Uint8Array | string;

function bytesOf(value: Bytes, label: string): Uint8Array {
  if (typeof value !== 'string') {
    return value;
  }

  try {
    return fromHex(value.trim().replace(/^st:[a-z0-9-]+:/i, ''));
  } catch {
    throw new StealthError('invalid-hex', `${label} is not valid hex`);
  }
}

// ------------------------------------------------------------------ keys

/**
 * The message a wallet asks its user to sign to derive scheme 3 keys with {@link masterKeyFromSignature}.
 * Show it as is. Not part of ERC-8441.
 */
export const KEY_DERIVATION_MESSAGE =
  'Derive my ERC-8441 scheme 3 stealth receiving keys (version 1). Sign only on a site you trust. This does not send a transaction.';

const SIGNATURE_SALT = 'ephmoney/stealth-receive/pq-master/v1';

const HALF_N = CURVE_ORDER >> 1n;

function hkdfMaster(rs: Uint8Array): Uint8Array {
  return hkdf(sha256, rs, utf8ToBytes(SIGNATURE_SALT), utf8ToBytes('pq-stealth-master'), 32);
}

/** Split and check `r || s || v`: 65 bytes, `1 <= r, s <= n - 1` (8441-01). */
function signatureScalars(signature: Bytes): { r: bigint; s: bigint; rs: Uint8Array } {
  const sig = bytesOf(signature, 'signature');

  if (sig.length !== 65) {
    throw new StealthError('invalid-length', 'signature must be 65 bytes (r || s || v)');
  }

  const r = bytesToBigInt(sig.slice(0, 32));
  const s = bytesToBigInt(sig.slice(32, 64));

  if (r < 1n || r >= CURVE_ORDER || s < 1n || s >= CURVE_ORDER) {
    throw new StealthError('invalid-scalar', 'signature r and s must be in [1, n - 1]');
  }

  return { r, s, rs: sig.slice(0, 64) };
}

function scalar32(x: bigint): Uint8Array {
  return fromHex(`0x${x.toString(16).padStart(64, '0')}`);
}

/**
 * A 32-byte keygen master from a 65-byte ECDSA signature (`r || s || v`) over
 * {@link KEY_DERIVATION_MESSAGE}: `HKDF-SHA256(ikm = r || low_s, salt, info, 32)`. `v` is ignored, so
 * `0/1` and `27/28` encodings agree, and `s` is normalized to low-S (`s > n/2` becomes `n - s`), so the two
 * malleable forms of one signature give the same keys (bug bounty 8441-01). `r` and `s` must be in `[1, n - 1]`.
 * For a low-S signature (what RFC 6979 wallets return) the result is unchanged from 0.5.x. The wallet must sign
 * deterministically, or the keys cannot be re-derived: when in doubt store the master instead.
 * Treat the signature as a secret. This is an SDK convention, not part of ERC-8441.
 */
export function masterKeyFromSignature(signature: Bytes): Uint8Array {
  const { r, s } = signatureScalars(signature);
  const low = s > HALF_N ? CURVE_ORDER - s : s;
  const ikm = new Uint8Array(64);
  ikm.set(scalar32(r), 0);
  ikm.set(scalar32(low), 32);
  return hkdfMaster(ikm);
}

/**
 * The master SDK 0.5.x and earlier derived from a high-S signature (raw `r || s`, before 8441-01), or `null` when
 * the signature is low-S and both derivations agree. Use it only to find keys a user already registered with an
 * older version: derive with {@link masterKeyFromSignature} first, and fall back to this when the meta-address
 * on chain does not match. See {@link masterKeyCandidatesFromSignature}.
 */
export function legacyMasterKeyFromSignature(signature: Bytes): Uint8Array | null {
  const { s, rs } = signatureScalars(signature);
  return s > HALF_N ? hkdfMaster(rs) : null;
}

/** The normalized master first, then the legacy twin when it differs (high-S input). */
export function masterKeyCandidatesFromSignature(signature: Bytes): Uint8Array[] {
  const legacy = legacyMasterKeyFromSignature(signature);
  return legacy === null ? [masterKeyFromSignature(signature)] : [masterKeyFromSignature(signature), legacy];
}

export type PqKeys = {
  /** Public meta-address, `0x` + 2500 hex digits (1250 bytes). Safe to share. */
  metaAddress: Hex;
  /** `st:eth:0x...` text form. */
  metaUri: string;
  /** `keccak256(metaAddress)`: what `commitKeys` stores. */
  commitment: Hex;
  /** `spending_sk`, 32 bytes. Secret. */
  masterKey: Hex;
  /** `viewing_ec || d || z`, 96 bytes. Secret, may be delegated to a scanning service. */
  trackingKey: Hex;
  /** Index used with `deriveKeys`, store it with the master. 0 for random keys. */
  keygenIndex: number;
};

/**
 * Generate scheme 3 keys. With `master` or `signature` it is deterministic (ERC-8441 reference
 * derivation, wire-compatible with `kohaku-stealth`); with neither it draws fresh randomness and also
 * returns the 128-byte `seed`.
 */
export function generatePqKeys(opts: { master?: Bytes; signature?: Bytes; index?: number } = {}): PqKeys & { seed?: Hex } {
  if (opts.master !== undefined && opts.signature !== undefined) {
    throw new StealthError('invalid-key', 'pass master or signature, not both');
  }

  const master = opts.master !== undefined ? bytesOf(opts.master, 'master') : opts.signature !== undefined ? masterKeyFromSignature(opts.signature) : null;

  if (master !== null) {
    const out = deriveKeys(master, opts.index ?? 0);
    return describe(out.metaAddress, out.masterKey, out.trackingKey, out.keygenIndex);
  }

  const random = generateRandomKeys();

  return { ...describe(random.metaAddress, random.masterKey, random.trackingKey, 0), seed: toHex(random.seed) };
}

function describe(metaAddress: Uint8Array, masterKey: Uint8Array, trackingKey: Uint8Array, keygenIndex: number): PqKeys {
  return {
    metaAddress: toHex(metaAddress),
    metaUri: metaAddressToUri(decodeMetaAddress(metaAddress)),
    commitment: toHex(keccak_256(metaAddress)),
    masterKey: toHex(masterKey),
    trackingKey: toHex(trackingKey),
    keygenIndex,
  };
}

// ------------------------------------------------------------------ sender

export type PreparedPqPayment = {
  stealthAddress: Hex;
  /** `epk || ct`, 1121 bytes as hex. */
  ephemeralPubKey: Hex;
  viewTag: number;
  metadata: Hex;
  announceTx: { to: string; value: '0x0'; data: Hex };
  sendTx: { to: Hex; value: string; data: '0x' };
};

/**
 * Sender: a one-time address for a 1250-byte meta-address (hex, `st:eth:` URI or bytes), plus the two
 * transactions (pay, then announce under schemeId 3). The meta-address passes the Section 2.2 checks
 * first. If it came from a commitment, use {@link resolveCommittedMetaAddress}, which also checks the hash.
 */
export function preparePqPayment(opts: { metaAddress: Bytes; amountWei: bigint; testing?: TestRandomness }): PreparedPqPayment {
  if (opts.amountWei <= 0n) {
    throw new StealthError('invalid-length', 'amount must be positive');
  }

  const generated = generateStealthAddress(bytesOf(opts.metaAddress, 'metaAddress'), opts.testing);
  const metadata = nativeTransferMetadata(generated.viewTag, opts.amountWei);

  return {
    stealthAddress: generated.stealthAddress,
    ephemeralPubKey: toHex(generated.ephemeralPubKey),
    viewTag: generated.viewTag,
    metadata: toHex(metadata),
    announceTx: {
      to: ANNOUNCER,
      value: '0x0',
      data: encodeAnnounce({
        schemeId: SCHEME_ID,
        stealthAddress: generated.stealthAddress,
        ephemeralPubKey: generated.ephemeralPubKey,
        metadata,
      }),
    },
    sendTx: { to: generated.stealthAddress, value: `0x${opts.amountWei.toString(16)}`, data: '0x' },
  };
}

// ------------------------------------------------------------------ receiver

/** `eth_getLogs` filter for schemeId 3 announcements on the canonical Announcer. */
export function pqAnnouncementLogFilter(opts: { fromBlock: string | number; toBlock?: string | number; announcer?: string }): {
  address: string;
  topics: string[];
  fromBlock: string;
  toBlock: string;
} {
  const hex = (v: string | number): string => (typeof v === 'string' ? v : `0x${v.toString(16)}`);

  return {
    address: opts.announcer ?? ANNOUNCER,
    topics: [ANNOUNCEMENT_TOPIC, `0x${SCHEME_ID.toString(16).padStart(64, '0')}`],
    fromBlock: hex(opts.fromBlock),
    toBlock: hex(opts.toBlock ?? 'latest'),
  };
}

export type PqLog = {
  topics?: readonly string[];
  data?: string;
  blockNumber?: string | number;
  transactionHash?: string;
  logIndex?: string | number;
};

export type PqPayment = {
  stealthAddress: Hex;
  /** Native ETH amount in wei when the metadata carries the ERC-5564 ETH marker, else `null`. */
  amountWei: bigint | null;
  blockNumber: number | null;
  transactionHash: string | null;
  logIndex: number | null;
  /** The one-time private key, only when `masterKey` was supplied. Secret. */
  stealthPrivateKey?: Hex;
};

export type PqScanKeys = {
  /** 96-byte tracking key `viewing_ec || d || z`. */
  trackingKey: Bytes;
  /** The recipient meta-address, to check that the tracking key belongs to it. */
  metaAddress: Bytes;
  /** `spending_sk`. When present, matches also carry the one-time private key. */
  masterKey?: Bytes;
};

const ETH_MARKER = fromHex('0xeeeeeeee' + 'ee'.repeat(20));

function ethAmount(metadata: Uint8Array): bigint | null {
  return metadata.length >= 57 && bytesEqual(metadata.slice(1, 25), ETH_MARKER) ? bytesToBigInt(metadata.slice(25, 57)) : null;
}

/** Build the reusable scanner (one ML-KEM keygen) for {@link scanPqLogs}. */
export function createPqScanner(keys: Pick<PqScanKeys, 'trackingKey' | 'metaAddress'>): Scanner {
  return bindScanner(bytesOf(keys.trackingKey, 'trackingKey'), decodeMetaAddress(bytesOf(keys.metaAddress, 'metaAddress')));
}

/**
 * Open a key-holding {@link Receiver} for scheme 3 from the same fields {@link generatePqKeys} returns.
 * Keys are parsed and expanded once (one ML-KEM keygen) and reused by every scan; call `close()` to
 * zero-fill them. Throws `key-mismatch` when the keys do not belong to `metaAddress`.
 */
export function createPqReceiver(keys: Pick<PqKeys, 'masterKey' | 'trackingKey' | 'metaAddress'>): Receiver {
  const receiver = createReceiver({ spendingKey: bytesOf(keys.masterKey, 'masterKey'), trackingKey: bytesOf(keys.trackingKey, 'trackingKey') });

  if (!bytesEqual(receiver.publicMetaAddress, bytesOf(keys.metaAddress, 'metaAddress'))) {
    receiver.close();
    throw new StealthError('key-mismatch', 'keys do not belong to this meta-address');
  }

  return receiver;
}

export type ScanPqOptions = {
  /** With a {@link Receiver}: add the one-time private key to each payment (a Receiver always holds the spending key). Default false. */
  withKeys?: boolean;
};

/**
 * Recipient: find the payments in a list of Announcer logs. Skips everything that is not a valid
 * schemeId 3 announcement for these keys (view tag first, then ML-KEM decapsulation, then the address).
 * Pass a scanner from {@link createPqScanner}, or a {@link Receiver} from {@link createPqReceiver},
 * to scan several batches without repeating keygen.
 */
export function scanPqLogs(logs: Iterable<PqLog>, keys: PqScanKeys | (Scanner & { masterKey?: Bytes }) | Receiver, opts: ScanPqOptions = {}): PqPayment[] {
  let receiver: Receiver | null = null;
  let scanner: Scanner | null = null;
  let masterKey: Uint8Array | null = null;

  if ('scanOne' in keys) {
    receiver = keys;
  } else {
    scanner = 'decapsulationKey' in keys ? keys : createPqScanner(keys);
    masterKey = keys.masterKey !== undefined ? bytesOf(keys.masterKey, 'masterKey') : null;
  }

  if (masterKey !== null && scanner !== null && !bytesEqual(publicKeyOf(masterKey), scanner.spendingPublicKey)) {
    throw new StealthError('key-mismatch', 'masterKey does not match the spending key of this meta-address');
  }

  const seen = new Set<string>();
  const out: PqPayment[] = [];

  for (const log of logs) {
    const decoded = decodeAnnouncementLog({ topics: log.topics ?? [], data: log.data ?? '0x' });

    if (decoded === null || decoded.schemeId !== BigInt(SCHEME_ID)) {
      continue;
    }

    let match;

    try {
      match = receiver !== null ? receiver.scanOne(decoded) : scanAnnouncement(scanner!, decoded);
    } catch (error) {
      if (receiver !== null && receiver.closed) throw error;

      continue;
    }

    if (match === null || seen.has(match.stealthAddress)) {
      continue;
    }

    seen.add(match.stealthAddress);

    const payment: PqPayment = {
      stealthAddress: match.stealthAddress,
      amountWei: ethAmount(decoded.metadata),
      blockNumber: safeLogNumber(log.blockNumber),
      transactionHash: log.transactionHash ?? null,
      logIndex: safeLogNumber(log.logIndex),
    };

    if (receiver !== null) {
      if (opts.withKeys === true) payment.stealthPrivateKey = toHex(receiver.deriveStealthKey(match));
    } else if (masterKey !== null) {
      payment.stealthPrivateKey = toHex(stealthKeyFor(masterKey, match.stealthAddress, match.sharedSecret));
    }

    out.push(payment);
  }

  return out;
}

// ------------------------------------------------------------------ commitments

/**
 * ERC-8441 Section 4.2 for received bytes: `keccak256(bytes)` equals the commitment, and the bytes pass
 * the Section 2.2 checks (length 1250, both points compressed on secp256k1, `ek` passes FIPS 203).
 * Throws `CommitmentMismatchError` or `StealthError`. Returns the decoded meta-address.
 */
export function verifyCommittedMetaAddress(bytes: Bytes, commitment: Bytes): MetaAddress {
  const raw = bytesOf(bytes, 'meta-address');

  assertCommitmentMatches(raw, commitment);

  return decodeMetaAddress(raw);
}

export type ResolvedMetaAddress = {
  /** Verified meta-address bytes as hex: safe to pass to {@link preparePqPayment}. */
  metaAddress: Hex;
  meta: MetaAddress;
  commitment: Hex;
  source: 'log' | 'provided';
};

/**
 * Sender: the verified meta-address of `registrant` from a commitments contract. Reads
 * `commitmentOf(registrant, 3)`, then takes the bytes from `opts.bytes` (an ENS record, IPFS, a payment
 * request, a wallet server) or else from the `StealthMetaAddressCommitted` log, and accepts them only if
 * they match the commitment and pass the Section 2.2 checks. Returns `null` when nothing is committed.
 * Throws when a commitment exists but no source delivers matching bytes.
 */
export async function resolveCommittedMetaAddress(
  rpc: Rpc,
  opts: { registry: string; registrant: string; schemeId?: number; bytes?: Bytes; fromBlock?: string | number; toBlock?: string | number; chunk?: number },
): Promise<ResolvedMetaAddress | null> {
  const schemeId = opts.schemeId ?? SCHEME_ID;
  const commitment = await readCommitment(rpc, { registry: opts.registry, registrant: opts.registrant, schemeId });

  if (commitment === null) {
    return null;
  }

  if (opts.bytes !== undefined) {
    const meta = verifyCommittedMetaAddress(opts.bytes, commitment);

    return { metaAddress: toHex(bytesOf(opts.bytes, 'bytes')), meta, commitment: commitment as Hex, source: 'provided' };
  }

  const found = await fetchCommittedBytes(rpc, { ...opts, schemeId });

  if (found === null) {
    throw new StealthError(
      'invalid-meta-address',
      'a commitment exists but no log carries matching bytes (commitHash, or the log expired): pass the bytes from another source',
    );
  }

  const meta = verifyCommittedMetaAddress(found.bytes, commitment);

  return { metaAddress: found.bytes as Hex, meta, commitment: commitment as Hex, source: 'log' };
}
