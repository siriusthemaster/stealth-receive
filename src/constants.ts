/** Canonical ERC-5564 Announcer (CREATE2, same address on Ethereum, Base, Arbitrum One, Robinhood Chain). */
export const ANNOUNCER = "0x55649E01B5Df198D18D95b5cc5051630cfD45564";
/** Canonical ERC-6538 Registry (CREATE2, same address on the same four chains). */
export const REGISTRY = "0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538";
/** Announcement(uint256 schemeId, address stealthAddress, address caller, bytes ephemeralPubKey, bytes metadata) */
export const ANNOUNCEMENT_TOPIC = "0x5f0eab8057630ba7676c49b4f21a0231414e79474595be8e4c432fbf6bf0f4e7";
export const SCHEME_ID = 1;
export const SCHEME_TOPIC = "0x0000000000000000000000000000000000000000000000000000000000000001";
export const ETH_TOKEN = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE";
export const ETH_SELECTOR = "0xeeeeeeee";

export const HONESTY =
  "Stealth hides the link to the receiver. The sender, the amount and the time stay visible on-chain. This is not a mixer and funds are not pooled.";

/** Demo keys from the ephemeral worked example. Never fund them. */
export const WORKED_EXAMPLE = {
  P_spend: "0x023be430d8668638a68ff14b443d0751feb962baac1ef8b19f7689b98ab7372672",
  P_view: "0x021e1d22fe68906d331fbf56d8d377da2c5ee96af9ff18773cdd62ba0e997282a3",
  P_e: "0x0379cc9a6af9d816bc02cdad69aea1eb9f55b43e5fa0331e86f99c3698442d555d",
  s_h: "0xc17d8e71241c4fefb2a5c06f3080e359ec67ce42f3123736d6381ce5af956076",
  viewTag: "0xc1",
  stealth: "0xF236126F35184De906A7Cdeb00432a682F8352F4",
} as const;

export const CHAIN = {
  eth: { id: 1, key: "eth", name: "Ethereum", hex: "0x1" },
  base: { id: 8453, key: "base", name: "Base", hex: "0x2105" },
  arb: { id: 42161, key: "arb", name: "Arbitrum One", hex: "0xa4b1" },
  rh: { id: 4663, key: "rh", name: "Robinhood Chain", hex: "0x1237" },
} as const;
