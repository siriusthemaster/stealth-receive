import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";

export interface StealthReceipt {
  chainId: number;
  blockNumber: number;
  txHash: string;
  stealthAddress: string;
  ephemeralPubKey: string;
  assetSymbol: string;
  tokenAddress: string;
  amountWei: string;
  timestampIso: string;
  destinationVault?: string;
}

export interface ComplianceBundle {
  schemaVersion: "ephemeral-view-proof/1.0";
  viewKeyFingerprint: string;
  generatedAtIso: string;
  receiptCount: number;
  merkleRoot: string;
  receipts: StealthReceipt[];
  note: string;
}

function sha256Hex(data: string): string {
  return "0x" + bytesToHex(sha256(utf8ToBytes(data)));
}

function canonicalReceiptPreimage(r: StealthReceipt): string {
  // JSON array encoding prevents delimiter-collision attacks across arbitrary string fields.
  return JSON.stringify([
    r.chainId,
    r.blockNumber,
    r.txHash.toLowerCase(),
    r.stealthAddress.toLowerCase(),
    r.ephemeralPubKey.toLowerCase(),
    r.assetSymbol,
    r.tokenAddress.toLowerCase(),
    r.amountWei,
    r.timestampIso,
    (r.destinationVault ?? "").toLowerCase(),
  ]);
}

// Code unit order, not localeCompare: a Danish or Norwegian locale sorts "aa" after "z", so the same
// receipts would give a different root on another machine.
function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareReceipts(a: StealthReceipt, b: StealthReceipt): number {
  return (
    a.chainId - b.chainId ||
    a.blockNumber - b.blockNumber ||
    compareStrings(a.txHash.toLowerCase(), b.txHash.toLowerCase()) ||
    compareStrings(a.stealthAddress.toLowerCase(), b.stealthAddress.toLowerCase()) ||
    // One transaction can pay several assets to one stealth address: order those by the full leaf.
    compareStrings(canonicalReceiptPreimage(a), canonicalReceiptPreimage(b))
  );
}

export function computeReceiptsRoot(receipts: StealthReceipt[]): string {
  if (receipts.length === 0) return sha256Hex("EMPTY_RECEIPT_SET");
  let level = receipts
    .slice()
    .sort(compareReceipts)
    .map((r) => sha256Hex("LEAF|" + canonicalReceiptPreimage(r)));

  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      next.push(sha256Hex("NODE|" + left + "|" + right));
    }
    level = next;
  }
  return level[0]!;
}

/**
 * Deterministic View-Key Compliance Export:
 * Produces a selective disclosure JSON/CSV proof for tax/accounting without touching or exporting spending keys.
 */
export function buildComplianceBundle(
  viewPubKeyHex: string,
  receipts: StealthReceipt[],
  generatedAtIso = new Date().toISOString()
): ComplianceBundle {
  const normalizedView = viewPubKeyHex.trim().toLowerCase();
  if (!/^0x[0-9a-f]{64,130}$/.test(normalizedView) || normalizedView.length % 2 !== 0) {
    throw new Error("Invalid view public key hex format");
  }
  const sorted = receipts.slice().sort(compareReceipts);

  return {
    schemaVersion: "ephemeral-view-proof/1.0",
    viewKeyFingerprint: sha256Hex("VIEW_KEY_FP|" + normalizedView),
    generatedAtIso,
    receiptCount: sorted.length,
    merkleRoot: computeReceiptsRoot(sorted),
    receipts: sorted,
    note: "Selective disclosure generated strictly from view-key scan outputs. Spending keys are never accessed or included.",
  };
}

function csvEscape(raw: string): string {
  // Guard against spreadsheet formula injection (=, +, -, @, tab, CR)
  const v = /^[=+\-@\t\r]/.test(raw) ? "'" + raw : raw;
  if (/[",\r\n]/.test(v)) return '"' + v.replaceAll('"', '""') + '"';
  return v;
}

export function exportComplianceCsv(bundle: ComplianceBundle): string {
  const header = [
    "chainId",
    "blockNumber",
    "txHash",
    "stealthAddress",
    "assetSymbol",
    "tokenAddress",
    "amountWei",
    "timestampIso",
    "destinationVault",
    "bundleMerkleRoot",
  ].join(",");

  const rows = bundle.receipts.map((r) =>
    [
      String(r.chainId),
      String(r.blockNumber),
      r.txHash,
      r.stealthAddress,
      r.assetSymbol,
      r.tokenAddress,
      r.amountWei,
      r.timestampIso,
      r.destinationVault ?? "",
      bundle.merkleRoot,
    ]
      .map(csvEscape)
      .join(",")
  );
  return [header, ...rows].join("\n") + "\n";
}
