# Changelog

## Unreleased

Added

* Pay links, byte-compatible with eph.money/r: `buildPayLink`, `parsePayLink`, `parsePayLinkAmount`, `payLinkChain`, `PAY_LINK_CHAINS`, `PAY_LINK_HOST`, `PAY_LINK_MAX_ETH`, `PAY_LINK_NOTE_MAX`. Main entry, Node 18 compatible, no new dependency. Tests check them against vectors from the live /r bundle.
* Pay-link scan settings, the same as eph.money/r-scan: `PAY_LINK_SCAN` (Announcer, scheme id, topics, public RPC, eth_getLogs span, look-back, fixed start and the checked Announcer creation block for `eth`, `base`, `arb`, `rh`), `payLinkScanConfig`, `payLinkScanStart`, `payLinkScanFilter`, `payLinkScanPages`, `PAY_LINK_SCAN_MAX_PAGES`. Tests check them against the live /r-scan bundle and run an offline pay link, pay and scan round trip.

## 0.2.0

Additive release. Every 0.1.0 export is unchanged.

Added

* ERC-8441 scheme 3 (hybrid ML-KEM-768 + secp256k1) in a new entry point, `@ephmoney/stealth-receive/pq`. It is the erc8441-ts reference code and passes its official vectors. Hex-string helpers on top: `generatePqKeys` (from a master, a wallet signature or fresh randomness), `masterKeyFromSignature`, `KEY_DERIVATION_MESSAGE`, `preparePqPayment`, `pqAnnouncementLogFilter`, `createPqScanner`, `scanPqLogs`. Byte-level API as in the reference (`deriveKeys`, `generateStealthAddress`, `createScanner`, `scanAnnouncement`, `computeStealthKey`, `selectSuite`, ...).
* ERC-8441 section 4 registry commitment, exported from the main entry (Node 18 compatible): `encodeCommitKeys`, `encodeCommitHash`, `encodeCommitmentOf`, `encodeRegisterCommitment`, `buildCommitKeysTx`, `buildCommitHashTx`, `commitmentOfBytes`, `readCommitment`, `fetchCommittedBytes`, `parseCommittedLog`, `committedLogFilter`, `verifyCommitment`, `assertCommitmentMatches`, `httpRpc`, `COMMITMENTS_SEPOLIA`, `COMMITTED_TOPIC`.
* `/pq`: `verifyCommittedMetaAddress` (hash check plus the section 2.2 checks) and `resolveCommittedMetaAddress` (read the commitment, take the bytes from the log or another source, verify).
* Tests: the reference suite (140 tests), wallet-layer tests, offline commitment tests, and a read-only roundtrip against the live Sepolia contract.

Changed

* New runtime dependency `@noble/post-quantum`, loaded only by the `/pq` entry. `/pq` needs Node 20.19 or newer; the main entry still supports Node 18.
* `files` now ships `CHANGELOG.md`.

## 0.1.0

* ERC-5564 scheme 1 and ERC-6538 stealth receiving: keys, meta-address, derive, announce, scan.
