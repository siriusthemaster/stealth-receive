// 8441-01: one malformed RPC log field must not throw out of a whole scan batch. No dependencies.

/**
 * Integer field of an RPC log (`blockNumber`, `logIndex`) as a number, or `null` when absent or not a non-negative
 * safe integer. A malformed value (`1.5`, `'12.5'`, `'abc'`, NaN) no longer throws out of a whole scan batch.
 */
export function safeLogNumber(v: unknown): number | null {
  if (v === undefined || v === null) return null;
  try {
    let b: bigint;
    if (typeof v === 'bigint') b = v;
    else if (typeof v === 'number') {
      if (!Number.isSafeInteger(v)) return null;
      b = BigInt(v);
    } else if (typeof v === 'string') {
      const t = v.trim();
      if (!/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(t)) return null;
      b = BigInt(t);
    } else return null;
    return b >= 0n && b <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(b) : null;
  } catch {
    return null;
  }
}
