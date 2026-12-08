/**
 * One wallet flow for ERC-8441 scheme 3 receive with an honest post-quantum label.
 *
 * What scheme 3 protects: discovery. The payer encapsulates to the recipient's ML-KEM-768 key and
 * also does secp256k1 ECDH, so linking a payment to the recipient needs both broken (hybrid).
 * What it does not protect: spending. Every one-time address is a secp256k1 EOA, so funds sitting
 * there move with an ECDSA signature. Spending becomes post-quantum only after a sweep into an
 * account whose Post-Quantum Account Facts (ERCs PR 2327) read `post-quantum-only` on reviewed code.
 */
import { readPqAccountFacts, type PqAccountReport } from './account-facts.js';
import type { Eip1193Like } from '../poisoning.js';
import { SCHEME_ID } from './constants.js';
import { scanPqLogs, type PqLog, type PqPayment, type PqScanKeys, type ScanPqOptions } from './sdk.js';
import type { Receiver } from './receiver.js';
import type { Scanner } from './scanner.js';

export type PqReceiveLabel = {
  /** `post-quantum-hybrid` for scheme 3, `classical` for scheme 1. */
  discovery: 'post-quantum-hybrid' | 'classical';
  /** `ecdsa` unless funds are swept to a reviewed post-quantum-only account. */
  spending: 'ecdsa' | 'post-quantum-after-sweep';
  /** Short lines for the wallet UI, in this order. */
  lines: string[];
  /** The Account Facts report of the sweep destination, when one was checked. */
  destination: PqAccountReport | null;
};

export const PQ_LABEL_TEXT = Object.freeze({
  discoveryHybrid: 'Discovery: post-quantum hybrid (ML-KEM-768 + secp256k1). Linking this payment to you needs both broken.',
  discoveryClassical: 'Discovery: classical (secp256k1 only).',
  spendingEcdsa: 'Spending: ECDSA (secp256k1). The one-time address is a normal key, not post-quantum.',
  spendingAfterSweep: (scheme: string): string =>
    `Spending: ECDSA at the one-time address until swept, then post-quantum (${scheme}) at the destination account.`,
  destinationNotPq: (label: string): string => `Destination account reads "${label}" under Post-Quantum Account Facts, so spending stays ECDSA.`,
} as const);

/** The label for one receive, from the scheme and (optionally) the destination's Account Facts report. */
export function honestPqLabel(schemeId: number, destination: PqAccountReport | null = null): PqReceiveLabel {
  const lines: string[] = [schemeId === SCHEME_ID ? PQ_LABEL_TEXT.discoveryHybrid : PQ_LABEL_TEXT.discoveryClassical];
  const pqDestination = destination !== null && destination.spendingPostQuantum;

  if (pqDestination) {
    lines.push(PQ_LABEL_TEXT.spendingAfterSweep(destination.facts?.pqScheme || 'scheme not named'));
  } else {
    lines.push(PQ_LABEL_TEXT.spendingEcdsa);

    if (destination !== null) lines.push(PQ_LABEL_TEXT.destinationNotPq(destination.label));
  }

  return {
    discovery: schemeId === SCHEME_ID ? 'post-quantum-hybrid' : 'classical',
    spending: pqDestination ? 'post-quantum-after-sweep' : 'ecdsa',
    lines,
    destination,
  };
}

export type ReceivePqOptions = {
  logs: Iterable<PqLog>;
  keys: PqScanKeys | (Scanner & { masterKey?: string | Uint8Array }) | Receiver;
  /** Only used with a Receiver: add one-time private keys to the payments. */
  withKeys?: ScanPqOptions['withKeys'];
  /** Where received funds get swept (usually the user's main account). Read with Account Facts when a provider is given. */
  destination?: string;
  provider?: Eip1193Like;
  /** Code hashes of PQ account implementations the wallet has reviewed. Unreviewed code never earns a PQ spending label. */
  reviewedCodeHashes?: readonly string[];
  block?: string;
};

/**
 * Recipient flow: scan scheme 3 announcements, then label the result honestly. With `destination`
 * and `provider`, the destination's Account Facts decide whether spending can become post-quantum
 * after a sweep. Reads only (eth_getCode, eth_call); never signs or sends.
 */
export async function receivePqWithLabel(opts: ReceivePqOptions): Promise<{ payments: PqPayment[]; label: PqReceiveLabel }> {
  const payments = scanPqLogs(opts.logs, opts.keys as PqScanKeys, { withKeys: opts.withKeys });
  let destination: PqAccountReport | null = null;

  if (opts.destination !== undefined && opts.provider !== undefined) {
    destination = await readPqAccountFacts(opts.provider, opts.destination, {
      block: opts.block,
      reviewedCodeHashes: opts.reviewedCodeHashes,
    });
  }

  return { payments, label: honestPqLabel(SCHEME_ID, destination) };
}
