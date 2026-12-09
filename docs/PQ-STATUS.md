# Post-quantum status of ERC-8441 scheme 3 in @ephmoney/stealth-receive (plain English)

Status as of 9 December 2026. This page says what this package can and cannot claim about an attacker with a large quantum computer. It certifies nothing. No third party has reviewed this package; the tests and the erc8441-ts conformance suite are our own checks against the ERC text.

ERC-8441 is by namnc ([ERC-8441](https://eips.ethereum.org/EIPS/eip-8441), [Magicians thread](https://ethereum-magicians.org/t/erc-8441-hybrid-post-quantum-stealth-address-scheme/29923)). The `/pq` module of this package receives ERC-5564 `schemeId` 3 (hybrid ML-KEM-768, FIPS 203, and secp256k1). Since 0.5.0 the wallet kit is hybrid by default: scheme 3 first, ERC-5564 scheme 1 as the fallback.

## Recommended public wording

Wallets and integrators that want one sentence should use this one, unchanged:

> Payments to an ERC-8441 address use hybrid ML-KEM-768 and secp256k1 for discovery, so linking a payment to the recipient takes breaking both. Spending is still a normal Ethereum signature.

## What scheme 3 protects against a quantum attacker

- **Discovery and unlinkability of new payments.** The payment secret `ss` is derived from an ML-KEM-768 shared secret and a secp256k1 ECDH secret through the ERC's combiner. To learn which announcement belongs to which meta-address, an attacker has to recover `ss`, which needs ML-KEM-768 broken as well as secp256k1. Shor's algorithm breaks only the secp256k1 half.
- **Harvest now, decrypt later.** Announcements recorded today stay unlinkable to a future quantum attacker as long as ML-KEM-768 holds. This is the main difference from ERC-5564 scheme 1, where every past announcement becomes linkable once secp256k1 falls.
- **Funds in a one-time address that has never signed.** The address is a keccak256 hash of the one-time public key. Until that address signs a transaction (or a 7702 authorization), its public key is not on chain, and recovering the one-time key needs `ss` as well as the master spending key.

## What scheme 3 does not protect

- **Spending.** The one-time private key is `(spending_sk + H(ss)) mod n` and it signs with ECDSA over secp256k1. Once an address has signed, its public key is public and a quantum attacker can recover the one-time key and move what is left. Sweep a one-time address in a single transaction and do not reuse it.
- **The master spending public key.** `spending_pk` is published in the meta-address (ERC-6538 registry or ERC-8441 commitment). A quantum attacker can recover `spending_sk` from it. That alone does not open a payment (it still needs `ss`), but anyone who also gets one `ss` (from a leaked scanner, a broken ML-KEM, or a careless log) gets that payment's key. Never log or export `ss` next to the master key (section 2.6 of the ERC).
- **On-chain metadata.** Amount, token, time, the Announcer call, gas funding and where the funds go after a sweep are public and classical. A view tag leaks one byte per announcement by design. None of this depends on the KEM.
- **ERC-5564 scheme 1 payments.** The 0.5.0 kit also registers and scans scheme 1 so that senders without scheme 3 can still pay. Those payments have classical-only discovery privacy, and `prepareHybridPaymentTo` returns `schemeId`, `fellBack` and `CLASSICAL_ONLY_NOTE` so the wallet can label them. Pass `schemes: [3]` to receive under scheme 3 only.
- **Keys derived from a wallet signature.** Scheme 3 keys derived from an ECDSA signature or from a secp256k1 key are only as strong as that key against a quantum attacker. The kit's `unlock(signature)` derives keys from a wallet signature, so for those users discovery is only as strong as the wallet's secp256k1 key. Keys from a random seed or a BIP-39 phrase are in scope.
- **Everything else on Ethereum.** Transaction signatures of the sender, the registry write, the relayer and the RPC transport are classical.

## What we do not claim

No document about this package should say:

- that it is "post-quantum secure" or "quantum proof" without the limits above;
- that spending is post-quantum;
- that it is "as secure as ML-KEM-768" or has a NIST security category of its own;
- that it is audited or reviewed by a third party;
- any bit-security number for the hybrid as a whole.

## Open items

| # | Item | Status |
|---|---|---|
| 1 | A post-quantum spend path for one-time addresses (EIP-8141 frames, EIP-8151, or a PQ signature precompile from the EIP-8288 line) | Open. Depends on the fork that ships it |
| 2 | Formal statement of the combiner as a hybrid KEM (IND-CCA if either component holds) for the exact ERC construction | Open. We rely on the ERC's argument and the standard results for concatenation combiners |
| 3 | Constant-time behaviour of the JavaScript ML-KEM and secp256k1 code (`@noble/post-quantum`, `@noble/curves`) on every runtime | Open. Not measured by us |
| 4 | Independent review of this package | Open. Issues and reports go to [SECURITY.md](../SECURITY.md) |
| 5 | Scheme 1 payments that already exist stay linkable to a future quantum attacker | Cannot be fixed after the fact. Migrate receiving to scheme 3 |

Corrections are welcome as issues in this repository.
