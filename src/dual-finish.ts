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
  private readonly inFlight = new Map<string, Promise<PaymentRecord>>();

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
   *
   * Submits a payment at most once per tracker: a call made while another is running shares its result,
   * and a payment that is already submitted or confirmed is returned as it is, with no relay or wallet
   * call. If both paths fail, the payment can be submitted again. To replace a submitted transaction
   * that never lands, send the new one yourself and record it with `advance`.
   */
  async submitViaRelayerOrFallback(
    paymentId: string,
    relayCall: () => Promise<{ ok: true; txHash: string } | { ok: false; reason: string }>,
    ownWalletFallback?: () => Promise<{ txHash: string }>
  ): Promise<PaymentRecord> {
    const rec = this.records.get(paymentId);
    if (!rec) throw new Error(`Unknown paymentId: ${paymentId}`);

    const running = this.inFlight.get(paymentId);
    if (running) return running;
    if (this.isSubmitted(rec)) return rec;

    const run = this.submitOnce(paymentId, relayCall, ownWalletFallback);
    this.inFlight.set(paymentId, run);
    try {
      return await run;
    } finally {
      this.inFlight.delete(paymentId);
    }
  }

  private isSubmitted(rec: PaymentRecord): boolean {
    return STAGE_ORDER[rec.stage] >= STAGE_ORDER.SUBMITTED_RELAYER;
  }

  private async submitOnce(
    paymentId: string,
    relayCall: () => Promise<{ ok: true; txHash: string } | { ok: false; reason: string }>,
    ownWalletFallback?: () => Promise<{ txHash: string }>
  ): Promise<PaymentRecord> {
    const relayRes = await relayCall();
    // A chain watcher may have advanced the payment while the relay call was running.
    const current = this.records.get(paymentId)!;
    if (relayRes.ok) {
      if (current.stage === "CONFIRMED") return current;
      return this.advance(
        paymentId,
        "SUBMITTED_RELAYER",
        `Relayed tx ${relayRes.txHash.slice(0, 10)}...`,
        relayRes.txHash
      );
    }

    // Relay failed: DO NOT write a phantom SUBMITTED_RELAYER row.
    if (ownWalletFallback && !this.isSubmitted(current)) {
      const direct = await ownWalletFallback();
      const latest = this.records.get(paymentId)!;
      if (latest.stage === "CONFIRMED") return latest;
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
