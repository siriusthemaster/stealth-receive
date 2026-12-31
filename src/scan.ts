import { safeLogNumber } from "./lognum.js";
import { secp256k1 } from "@noble/curves/secp256k1";
import { ANNOUNCEMENT_TOPIC, SCHEME_ID } from "./constants.js";
import { spendPrivateKeyFrom } from "./derive.js";
import { checksumAddress, decodeBytesAt, isHexBytes, parseHex, strip0x, toHex } from "./hex.js";
import {
  hashSharedSecret,
  pointFromHex,
  publicKeyToAddress,
  sharedSecretCompressed,
  stealthAddressFromSpendAndShared,
  type StealthKeys,
  viewTagFromSharedHash,
} from "./meta.js";

export type ScanHit = {
  match: true;
  sharedHash: string;
  viewTag: string;
  stealthAddress?: string;
  spendPrivateKey?: string;
  spendAddress?: string;
};

export type ScanMiss = { match: false; reason: string };

/**
 * Thrown when `scanAnnouncement` is asked for the spend key (`pSpend`) and the Announcement's
 * ephemeral public key is not a valid secp256k1 point. Without `pSpend` the same input is a miss.
 *
 * The Announcer is permissionless, so anyone can emit an Announcement with junk key bytes. A caller
 * that loops over raw logs and calls `scanAnnouncement` with `pSpend` should catch this error and
 * skip the log; `scanAnnouncements` already does.
 *
 * @example
 * try {
 *   r = scanAnnouncement({ pView, pSpend, PSpend, ephemeralPublicKey, expectedTag });
 * } catch (e) {
 *   if (e instanceof MalformedEphemeralKeyError) continue; // not a payment, skip this log
 *   throw e;
 * }
 */
export class MalformedEphemeralKeyError extends Error {
  readonly reason = "malformed ephemeral key";
  constructor(detail: string, cause?: unknown) {
    super(`malformed ephemeral key: ${detail}`);
    this.name = "MalformedEphemeralKeyError";
    if (cause !== undefined) (this as { cause?: unknown }).cause = cause;
  }
}

/**
 * Recipient: given the view key and an announcement's ephemeral pubkey, recover
 * the shared hash (and, if the spend key is provided, the one-time spend key).
 *
 * A malformed `ephemeralPublicKey` (empty, wrong length or prefix, a coordinate >= p, not on the
 * curve, or the point at infinity) is handled in two ways, depending on `pSpend`:
 * - without `pSpend`: returns `{ match: false, reason: "malformed ephemeral key" }` and never throws;
 * - with `pSpend`: throws `MalformedEphemeralKeyError` and returns no key.
 *
 * So a caller that loops over Announcer logs itself and passes `pSpend` must catch
 * `MalformedEphemeralKeyError` for each log, or one bad log stops the loop. `scanAnnouncements`
 * catches it and skips the log. A bad `pView`, `pSpend` or `PSpend` is the caller's own input and
 * still throws an ordinary `Error`.
 *
 * @throws {MalformedEphemeralKeyError} when `pSpend` is given and `ephemeralPublicKey` is not a valid
 *   secp256k1 point.
 */
export function scanAnnouncement(input: {
  pView: string;
  ephemeralPublicKey: string;
  expectedTag?: string | number | null;
  pSpend?: string;
  PSpend?: string;
}): ScanHit | ScanMiss {
  // The Announcer is permissionless, so the ephemeral key can be any bytes. Scanning reports a miss;
  // a call that would hand back the spend key (pSpend) refuses with a typed error instead.
  let ephemeralKey: ReturnType<typeof pointFromHex>;
  try {
    ephemeralKey = pointFromHex(input.ephemeralPublicKey);
  } catch (e) {
    if (input.pSpend !== undefined) {
      throw new MalformedEphemeralKeyError(e instanceof Error ? e.message : String(e), e);
    }
    return { match: false, reason: "malformed ephemeral key" };
  }
  const secret = sharedSecretCompressed(input.pView, ephemeralKey);
  const s_h = hashSharedSecret(secret);
  const tag = viewTagFromSharedHash(s_h);
  if (input.expectedTag !== undefined && input.expectedTag !== null) {
    const exp =
      typeof input.expectedTag === "string" ? parseInt(strip0x(input.expectedTag), 16) : input.expectedTag;
    if (tag !== exp) return { match: false, reason: "view tag mismatch" };
  }
  const out: ScanHit = {
    match: true,
    sharedHash: toHex(s_h),
    viewTag: `0x${tag.toString(16).padStart(2, "0")}`,
  };
  if (input.PSpend) out.stealthAddress = stealthAddressFromSpendAndShared(input.PSpend, s_h);
  if (input.pSpend) {
    const spendPriv = spendPrivateKeyFrom(input.pSpend, s_h);
    const spendPub = secp256k1.getPublicKey(strip0x(spendPriv), false);
    const addr = publicKeyToAddress(secp256k1.ProjectivePoint.fromHex(spendPub));
    out.spendPrivateKey = spendPriv;
    out.spendAddress = addr;
    if (!out.stealthAddress) out.stealthAddress = addr;
  }
  return out;
}

export type ParsedAnnouncement = {
  schemeId: number;
  stealthAddress: string;
  caller: string;
  ephemeralPublicKey: string;
  metadata: string;
  viewTag: string | null;
  token: "ETH" | null;
  amount: string | null;
  /**
   * Asset named by the ERC-5564 metadata: native ETH (selector 0xeeeeeeee) or an ERC-20 transfer
   * (selector 0xa9059cbb or 0x23b872dd), with the token address and amount from bytes 5 to 56.
   * `token`/`amount` above stay ETH only, as before; read ERC-20 payments from here.
   */
  asset?: AnnouncedAsset | null;
  blockNumber: number | null;
  txHash: string | null;
  logIndex: number | null;
};

export type AnnouncedAsset = { kind: "ETH" | "ERC20"; token: string; amount: string };

export const ERC20_METADATA_SELECTORS = ["a9059cbb", "23b872dd"] as const;

/** Decode the asset part of ERC-5564 metadata (view tag | selector | token | amount). Null when unknown. */
export function parseAnnouncedAsset(metadata: string): AnnouncedAsset | null {
  const md = strip0x(metadata || "").toLowerCase();
  if (md.length < 114 || !/^[0-9a-f]*$/.test(md)) return null;
  const sel = md.slice(2, 10);
  const amount = BigInt("0x" + md.slice(50, 114)).toString();
  if (sel === "eeeeeeee") return { kind: "ETH", token: "ETH", amount };
  if ((ERC20_METADATA_SELECTORS as readonly string[]).includes(sel)) {
    return { kind: "ERC20", token: checksumAddress("0x" + md.slice(10, 50)), amount };
  }
  return null;
}

export type RpcLog = {
  topics?: string[];
  data?: string;
  blockNumber?: string | number;
  transactionHash?: string;
  logIndex?: string | number;
};

export function parseAnnouncementLog(log: RpcLog): ParsedAnnouncement | null {
  try {
    const t = log.topics || [];
    if ((t[0] || "").toLowerCase() !== ANNOUNCEMENT_TOPIC) return null;
    const schemeId = Number(BigInt(t[1] || "0x0"));
    const stealthAddress = checksumAddress("0x" + strip0x(t[2] || "").slice(24));
    const caller = checksumAddress("0x" + strip0x(t[3] || "").slice(24));
    const data = log.data || "0x";
    const d = strip0x(data);
    parseHex(d);
    const o1 = Number(BigInt("0x" + d.slice(0, 64)));
    const o2 = Number(BigInt("0x" + d.slice(64, 128)));
    const ephemeralPublicKey = decodeBytesAt(data, o1);
    const metadata = decodeBytesAt(data, o2);
    const md = strip0x(metadata);
    const viewTag = md.length >= 2 ? "0x" + md.slice(0, 2).toLowerCase() : null;
    let token: "ETH" | null = null;
    let amount: string | null = null;
    if (md.length >= 114 && md.slice(2, 10).toLowerCase() === "eeeeeeee") {
      token = "ETH";
      amount = BigInt("0x" + md.slice(50, 114)).toString();
    }
    return {
      schemeId,
      stealthAddress,
      caller,
      ephemeralPublicKey,
      metadata,
      viewTag,
      token,
      amount,
      asset: parseAnnouncedAsset(metadata),
      blockNumber: safeLogNumber(log.blockNumber),
      txHash: log.transactionHash ?? null,
      logIndex: safeLogNumber(log.logIndex),
    };
  } catch {
    return null;
  }
}

/** One announcement seen for a stealth address: everything a log can say about the payment besides the keys. */
export type ObservedAnnouncement = Pick<
  ParsedAnnouncement,
  "caller" | "metadata" | "viewTag" | "token" | "amount" | "asset" | "blockNumber" | "txHash" | "logIndex"
>;

/**
 * Maximum number of distinct (metadata, caller) announcements retained per stealth address
 * in `ScannedPayment.announcements` and `scanPayLink` cursor state to bound memory under spam.
 * Conflicting metadata still sets `metadataConflict: true` even after this cap is reached, and the first
 * conflicting announcement then replaces the last stored copy, so the list always shows the conflict.
 */
export const MAX_ANNOUNCEMENTS_PER_ADDRESS = 64;

export type ScannedPayment = ParsedAnnouncement & {
  stealthPrivateKey: string;
  stealthAddress: string;
  /**
   * Distinct (metadata, caller) announcements seen for this stealth address, in input order,
   * capped at `MAX_ANNOUNCEMENTS_PER_ADDRESS` (64) entries per address.
   *
   * API semantics: top-level fields (`metadata`, `caller`, `token`, `amount`, `asset`,
   * `blockNumber`, `txHash`, `logIndex`) always reflect the first matching log in input order,
   * which may be a front-run or spoofed copy rather than the sender's original transaction.
   * Callers must inspect `metadataConflict` and `announcements` (and verify the on-chain balance)
   * before trusting top-level payment metadata.
   */
  announcements: ObservedAnnouncement[];
  /**
   * True when two announcements for this address carry different metadata, for example a different
   * token or amount (even if the conflicting announcement arrives after `MAX_ANNOUNCEMENTS_PER_ADDRESS`
   * entries have already been stored). The Announcer is permissionless, so a copy can be front-run
   * or replayed with metadata the sender never wrote: read the balance at the stealth address before
   * trusting either.
   */
  metadataConflict: boolean;
};

const observed = (a: ParsedAnnouncement): ObservedAnnouncement => ({
  caller: a.caller,
  metadata: a.metadata,
  viewTag: a.viewTag,
  token: a.token,
  amount: a.amount,
  asset: a.asset,
  blockNumber: a.blockNumber,
  txHash: a.txHash,
  logIndex: a.logIndex,
});

/**
 * Recipient: filter a list of announcer logs down to payments that belong to these keys.
 * A replayed Announcement (same stealth address announced again in a later transaction) is returned once.
 * Top-level fields reflect the first matching log in input order (which may be a front-run copy), while
 * `announcements` keeps up to `MAX_ANNOUNCEMENTS_PER_ADDRESS` (64) distinct (metadata, caller) pairs
 * and `metadataConflict` is set whenever any matching log carries different metadata (parity with `scanLog` in `/pq`).
 */
export function scanAnnouncements(
  logsOrAnnouncements: Array<RpcLog | ParsedAnnouncement>,
  keys: Pick<StealthKeys, "pView" | "pSpend" | "PSpend">,
): ScannedPayment[] {
  // The Announcer is permissionless, so anyone can re-emit a payment's Announcement, and overlapping
  // eth_getLogs pages can return one log twice. Report each stealth address once, as the scheme 3 scanners do,
  // but keep distinct (metadata, caller) copies (bounded per address) instead of dropping them without a trace.
  const byAddress = new Map<string, ScannedPayment>();
  const seenByAddress = new Map<string, Set<string>>();
  for (const item of logsOrAnnouncements || []) {
    const a: ParsedAnnouncement | null =
      item && "ephemeralPublicKey" in item && "schemeId" in item
        ? (item as ParsedAnnouncement)
        : parseAnnouncementLog(item as RpcLog);
    if (!a || a.schemeId !== SCHEME_ID || !isHexBytes(a.ephemeralPublicKey, 33) || !a.viewTag) continue;
    let r;
    try {
      r = scanAnnouncement({
        pView: keys.pView,
        ephemeralPublicKey: a.ephemeralPublicKey,
        expectedTag: a.viewTag,
        pSpend: keys.pSpend,
        PSpend: keys.PSpend,
      });
    } catch {
      continue;
    }
    if (!r.match || !r.stealthAddress || !r.spendPrivateKey || !r.spendAddress) continue;
    if (r.stealthAddress.toLowerCase() !== a.stealthAddress.toLowerCase()) continue;
    if (r.spendAddress.toLowerCase() !== a.stealthAddress.toLowerCase()) continue;
    const key = a.stealthAddress.toLowerCase();
    const md = a.metadata.toLowerCase();
    const caller = a.caller.toLowerCase();
    const dedupKey = `${md}|${caller}`;
    const known = byAddress.get(key);
    if (!known) {
      byAddress.set(key, {
        ...a,
        stealthPrivateKey: r.spendPrivateKey,
        stealthAddress: r.stealthAddress,
        announcements: [observed(a)],
        metadataConflict: false,
      });
      seenByAddress.set(key, new Set([dedupKey]));
      continue;
    }
    const firstConflict = !known.metadataConflict && md !== known.metadata.toLowerCase();
    if (firstConflict) known.metadataConflict = true;
    const seen = seenByAddress.get(key)!;
    if (seen.has(dedupKey)) continue;
    if (known.announcements.length >= MAX_ANNOUNCEMENTS_PER_ADDRESS) {
      // Full of copies with one metadata: the last one gives way, so the list always shows the conflict it is flagged for.
      if (firstConflict) known.announcements[known.announcements.length - 1] = observed(a);
      continue;
    }
    seen.add(dedupKey);
    known.announcements.push(observed(a));
  }
  return [...byAddress.values()];
}

/** eth_getLogs params a wallet or agent can send to any public RPC. Zero backend. */
export function announcementLogFilter(opts: { fromBlock: string | number; toBlock?: string | number }) {
  const hex = (v: string | number) => (typeof v === "string" ? v : "0x" + v.toString(16));
  return {
    address: "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
    topics: [ANNOUNCEMENT_TOPIC],
    fromBlock: hex(opts.fromBlock),
    toBlock: hex(opts.toBlock ?? "latest"),
  };
}
