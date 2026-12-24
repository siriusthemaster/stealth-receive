import { ANNOUNCER, CHAIN, REGISTRY } from "./constants.js";

/**
 * Display gate for stealth meta-addresses and receive addresses.
 *
 * A wallet must show an address only after it has checked two things: the chain id the wallet is
 * really on, and the deployment config it will use there (ERC-5564 Announcer, ERC-6538 Registry and
 * the scheme ids). If either check fails, the address is hidden and an error is shown instead, so a
 * wrong network or a swapped contract cannot make the user publish or pay to an address under a
 * config nobody verified. The gate is pure: no fetch, no storage, no IndexedDB, no WebSocket and no
 * clipboard.
 */

export type DeploymentConfig = {
  chainId: number;
  announcer: string;
  registry: string;
  schemeIds: readonly number[];
};

/** Scheme ids this package derives addresses for: 1 (ERC-5564 secp256k1) and 3 (ERC-8441 hybrid). */
export const SUPPORTED_SCHEME_IDS: readonly number[] = Object.freeze([1, 3]);

/** The canonical singletons on the chains listed in `CHAIN`. Pass your own list for other networks. */
export const KNOWN_DEPLOYMENTS: readonly DeploymentConfig[] = Object.freeze(
  Object.values(CHAIN).map((c) =>
    Object.freeze({ chainId: c.id, announcer: ANNOUNCER, registry: REGISTRY, schemeIds: SUPPORTED_SCHEME_IDS }),
  ),
);

export type DeploymentCheck = { ok: true; deployment: DeploymentConfig } | { ok: false; error: string };

export type VerifyDeploymentInput = {
  /** What the wallet reported (`eth_chainId`), as a number, bigint or 0x hex string. */
  observedChainId: unknown;
  /** The config the app is about to use. */
  config: unknown;
  /** The scheme the address belongs to. */
  schemeId: number;
  /** Verified deployments. Defaults to {@link KNOWN_DEPLOYMENTS}. */
  known?: readonly DeploymentConfig[];
};

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/u;

function chainIdOf(value: unknown): number | null {
  if (typeof value === "bigint") return value > 0n && value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : null;
  if (typeof value === "number") return Number.isSafeInteger(value) && value > 0 ? value : null;
  if (typeof value === "string" && /^0x[0-9a-fA-F]{1,14}$/u.test(value)) {
    const n = Number.parseInt(value.slice(2), 16);
    return Number.isSafeInteger(n) && n > 0 ? n : null;
  }
  return null;
}

function isSchemeList(value: unknown): value is number[] {
  return Array.isArray(value) && value.length > 0 && value.every((s) => Number.isSafeInteger(s) && s > 0);
}

/** Check a chain id and a deployment config against the verified list. Never throws. */
export function verifyDeployment(input: VerifyDeploymentInput): DeploymentCheck {
  const known = input.known ?? KNOWN_DEPLOYMENTS;
  const observed = chainIdOf(input.observedChainId);
  if (observed === null) return { ok: false, error: "Chain id not verified: the wallet did not report a valid chain id." };

  const cfg = input.config as Partial<DeploymentConfig> | null;
  if (cfg === null || typeof cfg !== "object") return { ok: false, error: "Deployment config missing." };
  if (!Number.isSafeInteger(cfg.chainId) || (cfg.chainId as number) <= 0) {
    return { ok: false, error: "Deployment config has no valid chain id." };
  }
  if (typeof cfg.announcer !== "string" || !ADDRESS_RE.test(cfg.announcer)) {
    return { ok: false, error: "Deployment config has no valid announcer address." };
  }
  if (typeof cfg.registry !== "string" || !ADDRESS_RE.test(cfg.registry)) {
    return { ok: false, error: "Deployment config has no valid registry address." };
  }
  if (!isSchemeList(cfg.schemeIds)) return { ok: false, error: "Deployment config has no valid scheme ids." };

  if (cfg.chainId !== observed) {
    return { ok: false, error: `Chain id mismatch: the wallet is on ${observed}, the config is for ${cfg.chainId}.` };
  }
  const ref = known.find((d) => d.chainId === observed);
  if (ref === undefined) return { ok: false, error: `No verified deployment for chain id ${observed}.` };
  if (cfg.announcer.toLowerCase() !== ref.announcer.toLowerCase()) {
    return { ok: false, error: `Announcer ${cfg.announcer} is not the verified announcer for chain id ${observed}.` };
  }
  if (cfg.registry.toLowerCase() !== ref.registry.toLowerCase()) {
    return { ok: false, error: `Registry ${cfg.registry} is not the verified registry for chain id ${observed}.` };
  }
  const unknownScheme = cfg.schemeIds.find((s) => !ref.schemeIds.includes(s));
  if (unknownScheme !== undefined) {
    return { ok: false, error: `Scheme id ${unknownScheme} is not verified for chain id ${observed}.` };
  }
  if (!cfg.schemeIds.includes(input.schemeId) || !ref.schemeIds.includes(input.schemeId)) {
    return { ok: false, error: `Scheme id ${input.schemeId} is not in the verified config for chain id ${observed}.` };
  }
  return { ok: true, deployment: ref };
}

export type AddressView =
  | { status: "verified"; schemeId: number; chainId: number; address: string; error: null }
  | { status: "unverified"; schemeId: number; address: null; error: string };

/**
 * What a UI should render for a meta-address or a receive address. `derive` runs only after the chain
 * id and the config pass {@link verifyDeployment}; otherwise the address is hidden (`address: null`)
 * and `error` says why. A `derive` that throws also hides the address.
 */
export function gateAddressDisplay(input: VerifyDeploymentInput & { derive: () => string }): AddressView {
  const check = verifyDeployment(input);
  if (!check.ok) return { status: "unverified", schemeId: input.schemeId, address: null, error: check.error };
  let address: string;
  try {
    address = input.derive();
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    return { status: "unverified", schemeId: input.schemeId, address: null, error: `Address not derived: ${detail}` };
  }
  return { status: "verified", schemeId: input.schemeId, chainId: check.deployment.chainId, address, error: null };
}
