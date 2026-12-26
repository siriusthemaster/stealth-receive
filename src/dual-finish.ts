export type SweepStage =
  | "IDLE"
  | "PREPARING"
  | "SIGNED"
  | "SUBMITTED_RELAYER"
  | "SUBMITTED_OWN_WALLET"
  | "CONFIRMED";

const STAGE_ORDER: Record<SweepStage, number> = {
  IDLE: 0,
  PREPARING: 1,
  SIGNED: 2,
  SUBMITTED_RELAYER: 3,
  SUBMITTED_OWN_WALLET: 3,
  CONFIRMED: 4,
};

function isSweepStage(v: unknown): v is SweepStage {
  return typeof v === "string" && Object.prototype.hasOwnProperty.call(STAGE_ORDER, v);
}

export interface PaymentRecord {
  paymentId: string;
  stealthAddress: string;
  amountWei: string;
  stage: SweepStage;
  txHash?: string;
  statusLine: string;
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

/**
 * Enforces dual-finish & monotonic single-line status invariants:
 * 1. Status stage only moves forward (never regresses).
 * 2. Relay failure leaves ZERO phantom pending rows (commits SUBMITTED_RELAYER only after relayer acceptance).
 * 3. Persists seen/claimed payments across reloads with try/catch memory fallback for strict browsers.
 */
export class DualFinishTracker {
  private readonly key = "ephemeral:dark-sweep:payments:v1";
  private readonly records = new Map<string, PaymentRecord>();
  private readonly storage: StorageLike | null;

  constructor(storage: StorageLike | null = null) {
    this.storage = storage;
    this.hydrate();
  }

  private hydrate(): void {
    if (!this.storage) return;
    try {
      const raw = this.storage.getItem(this.key);
      if (!raw) return;
      const parsed: unknown = JSON.parse(raw);
      if (!Array.isArray(parsed)) return;
      for (const item of parsed) {
        if (
          item &&
          typeof item === "object" &&
          typeof (item as PaymentRecord).paymentId === "string" &&
          typeof (item as PaymentRecord).stealthAddress === "string" &&
          typeof (item as PaymentRecord).amountWei === "string" &&
          typeof (item as PaymentRecord).statusLine === "string" &&
          isSweepStage((item as PaymentRecord).stage)
        ) {
          const rec = item as PaymentRecord;
          this.records.set(rec.paymentId, {
            paymentId: rec.paymentId,
            stealthAddress: rec.stealthAddress,
            amountWei: rec.amountWei,
            stage: rec.stage,
            statusLine: rec.statusLine,
            ...(typeof rec.txHash === "string" ? { txHash: rec.txHash } : {}),
          });
        }
      }
    } catch {
      // Strict privacy browser or corrupt storage: stay functional in memory.
    }
  }

  private persist(): void {
    if (!this.storage) return;
    try {
      this.storage.setItem(this.key, JSON.stringify([...this.records.values()]));
    } catch {
      // Memory fallback remains authoritative.
    }
  }

  registerSeen(paymentId: string, stealthAddress: string, amountWei: string): PaymentRecord {
    const existing = this.records.get(paymentId);
    if (existing) return existing;
    const rec: PaymentRecord = {
      paymentId,
      stealthAddress,
      amountWei,
      stage: "IDLE",
      statusLine: "Ready to sweep (relayer or own wallet)",
    };
    this.records.set(paymentId, rec);
    this.persist();
    return rec;
  }

  advance(paymentId: string, nextStage: SweepStage, statusLine: string, txHash?: string): PaymentRecord {
    const rec = this.records.get(paymentId);
    if (!rec) throw new Error(`Unknown paymentId: ${paymentId}`);
    if (STAGE_ORDER[nextStage] < STAGE_ORDER[rec.stage]) {
      throw new Error(`Monotonic status violation: ${rec.stage} -> ${nextStage}`);
    }
    const updated: PaymentRecord = {
      ...rec,
      stage: nextStage,
      statusLine,
      txHash: txHash ?? rec.txHash,
    };
    this.records.set(paymentId, updated);
    this.persist();
    return updated;
  }

  /**
   * Relay submission with zero phantom pending rows on relay failure:
   * Only commits SUBMITTED_RELAYER after relayer accepts and returns a txHash.
   */
  async submitViaRelayerOrFallback(
    paymentId: string,
    relayCall: () => Promise<{ ok: true; txHash: string } | { ok: false; reason: string }>,
    ownWalletFallback?: () => Promise<{ txHash: string }>
  ): Promise<PaymentRecord> {
    const rec = this.records.get(paymentId);
    if (!rec) throw new Error(`Unknown paymentId: ${paymentId}`);

    const relayRes = await relayCall();
    if (relayRes.ok) {
      return this.advance(
        paymentId,
        "SUBMITTED_RELAYER",
        `Relayed tx ${relayRes.txHash.slice(0, 10)}...`,
        relayRes.txHash
      );
    }

    // Relay failed: DO NOT write a phantom SUBMITTED_RELAYER row.
    if (ownWalletFallback) {
      const direct = await ownWalletFallback();
      return this.advance(
        paymentId,
        "SUBMITTED_OWN_WALLET",
        `Own-wallet fallback tx ${direct.txHash.slice(0, 10)}...`,
        direct.txHash
      );
    }
    return this.records.get(paymentId)!;
  }

  list(): PaymentRecord[] {
    return [...this.records.values()];
  }
}
