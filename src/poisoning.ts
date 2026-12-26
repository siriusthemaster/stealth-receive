/**
 * EIP-7702 address poisoning check for recipients picked from history.
 *
 * An EOA that delegates under EIP-7702 has the 23-byte code `0xef0100 || delegate`. Look-alike
 * accounts that delegate to a known poisoning contract are planted in transfer histories so a
 * user copies the wrong recipient. Before a wallet shows a recipient from history, it reads
 * `eth_getCode(recipient)` and warns when the delegate is on the list below.
 *
 * Source of the initial list:
 * https://ethereum-magicians.org/t/unlabeled-eip-7702-address-poisoning-infrastructure-26-687-delegated-look-alike-accounts-two-delegates/30651
 */

/** Where the initial delegate list comes from. */
export const POISONING_LIST_SOURCE: string =
  'https://ethereum-magicians.org/t/unlabeled-eip-7702-address-poisoning-infrastructure-26-687-delegated-look-alike-accounts-two-delegates/30651';

/** Delegates seen behind EIP-7702 look-alike accounts (checksummed, compare lowercased). */
export const KNOWN_POISONING_DELEGATES: readonly string[] = Object.freeze([
  '0x7bafbC8C81159fDdF5e1b825D7BA88de0007E40a',
  '0x0BcbfF74764Ca86325F0A3aCfC3deD47F2e7f9BE',
]);

/** EIP-7702 delegation designator prefix. */
export const DELEGATION_PREFIX = '0xef0100';

/** Warning text a wallet can show as is. */
export const POISONING_WARNING: string =
  'Warning: this address delegates (EIP-7702) to a contract seen in address poisoning. It may be a look-alike of an address you paid before. Check every character before you send.';

const HEX_ADDRESS = /^0x[0-9a-fA-F]{40}$/u;

/**
 * The delegate address from EIP-7702 code `0xef0100 || address`, lowercased, or `null` when the
 * code is empty, malformed or ordinary contract code.
 */
export function parseDelegation(code: string | null | undefined): string | null {
  if (typeof code !== 'string') {
    return null;
  }

  const hex = code.toLowerCase();

  if (hex.length !== 2 + 46 || !hex.startsWith(DELEGATION_PREFIX) || !/^0x[0-9a-f]+$/u.test(hex)) {
    return null;
  }

  return `0x${hex.slice(DELEGATION_PREFIX.length)}`;
}

export type PoisoningCheck = {
  /** The recipient that was checked, lowercased. */
  recipient: string;
  /** The code `eth_getCode` returned, lowercased (`0x` for none). */
  code: string;
  /** The EIP-7702 delegate, lowercased, or `null` when the recipient does not delegate. */
  delegate: string | null;
  /** True when the delegate is on the poisoning list. */
  knownPoisoning: boolean;
  /** {@link POISONING_WARNING} when `knownPoisoning`, else `null`. */
  warning: string | null;
};

/** Reads code at an address. `eth_getCode(address, 'latest')` on any RPC fits. */
export type GetCode = (address: string) => Promise<string>;

/** Minimal EIP-1193 provider shape (MetaMask, a Snap's `ethereum`, viem transports). */
export type Eip1193Like = { request: (args: { method: string; params?: unknown[] }) => Promise<unknown> };

/**
 * A {@link GetCode} backed by an EIP-1193 provider. An account without code is `0x`; any other answer that is not
 * hex (`null` from a broken node, for example) throws, so an unread recipient never passes as a clean one.
 */
export function getCodeFromProvider(provider: Eip1193Like): GetCode {
  return async (address) => {
    const result = await provider.request({ method: 'eth_getCode', params: [address, 'latest'] });

    if (typeof result !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/u.test(result)) {
      throw new Error('eth_getCode returned no code: the recipient could not be checked');
    }

    return result;
  };
}

/** Classify code already read for `recipient`. Pure, no RPC. */
export function classifyRecipientCode(
  recipient: string,
  code: string | null | undefined,
  list: readonly string[] = KNOWN_POISONING_DELEGATES,
): PoisoningCheck {
  if (!HEX_ADDRESS.test(recipient)) {
    throw new TypeError(`not an address: ${recipient}`);
  }

  const delegate = parseDelegation(code);
  const known = delegate !== null && list.some((entry) => entry.toLowerCase() === delegate);

  return {
    recipient: recipient.toLowerCase(),
    code: typeof code === 'string' && code.length > 0 ? code.toLowerCase() : '0x',
    delegate,
    knownPoisoning: known,
    warning: known ? POISONING_WARNING : null,
  };
}

/**
 * Read `eth_getCode(recipient)` and classify it. Call this before showing a recipient taken from
 * history. An RPC failure is thrown, not hidden, so the caller can decide to warn on failure.
 */
export async function checkRecipientPoisoning(
  recipient: string,
  getCode: GetCode,
  list: readonly string[] = KNOWN_POISONING_DELEGATES,
): Promise<PoisoningCheck> {
  if (!HEX_ADDRESS.test(recipient)) {
    throw new TypeError(`not an address: ${recipient}`);
  }

  return classifyRecipientCode(recipient, await getCode(recipient), list);
}
