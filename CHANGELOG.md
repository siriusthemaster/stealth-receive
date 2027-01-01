# Changelog

## 0.6.0 (not yet published)

BREAKING for PQ verifier callers: sets below 160 bits (ML-DSA-44, SLH-DSA-SHA2-128s) now throw `PqBelow160Error` unless the caller passes `allowBelow160: true` (or uses `legacyLocalPqVerifier`). Read the next section before upgrading from 0.5.x.

Changed (breaking)

* PQ verifier defaults to 160-bit capable parameter sets, following [Magicians 30775](https://ethereum-magicians.org/t/why-160-bits-should-be-ethereums-long-term-security-level/30775). `localPqVerifier`, `selectPqVerifier()` and `precompilePqVerifier()` now accept ML-DSA-65 (FIPS 204 category 3) and SLH-DSA-SHA2-192s (FIPS 205 category 3) and throw `PqBelow160Error` for ML-DSA-44 and SLH-DSA-SHA2-128s. Pass `allowBelow160: true` (or use `legacyLocalPqVerifier`) to keep verifying keys made before the move. A precompile path refuses a below-160 scheme before any RPC call. (PR #15)

* `scanAnnouncement`, `scanAnnouncements` and `scanLog` (`/pq`) skip an announcement whose `schemeId` is not a uint256, as erc8441-ts main does: a fraction, NaN or Infinity (before: `BigInt()` threw a `RangeError` and stopped the whole batch), and a string such as `"0x3"` or `"3"` (before: scanned as 3; the type is `number | bigint`). Logs decoded from the chain always carry a bigint and are unaffected. New export `normalizeSchemeId`. Test: `test/pq/schemeid-normalize.test.ts`.

* `deriveStealthKey` (`/pq`) returns `null` when `spending_sk + H(ss)` is 0 mod n, as erc8441-ts main does (its PR 18), instead of 32 zero bytes; `stealthKeyFor` then throws `no-valid-offset`. The address path already returned `null` at the point at infinity. Reaching this needs `H(ss)` to cancel the spending key, which an honest sender cannot arrange.

* `generateStealthAddress` (`/pq`) returns `schemeId` (the suite that made it) and draws `esk` as 32 random bytes, redrawn until `0 < esk < n` (ERC-8441 section 2.4), instead of noble's `randomPrivateKey` (48-byte reduction), as erc8441-ts main does (its PR 18). Results with fixed randomness are unchanged.

Added

* ERC-20 stealth payments (scheme 1). `buildErc20Metadata(viewTag, token, amount)` builds ERC-5564 metadata `view tag | 0xa9059cbb | token | amount`; `prepareTokenPayment({ metaAddress, token, amount })` returns the one-time address, `announceTx` and a token `transferTx`. `parseAnnouncedAsset(metadata)` and the new optional `asset` field on parsed announcements and scan results give `{ kind: "ETH" | "ERC20", token, amount }`; selectors 0xa9059cbb and 0x23b872dd are read as ERC-20. `token` and `amount` keep their old ETH-only meaning, so existing callers see no change. Found while preparing the CCIP Arbitrum Sepolia to Ethereum Sepolia USDC detection check: 0.5.2 detected the payment but returned `token: null, amount: null`.
* Tests: `test/erc20-metadata.test.ts` (7 tests: metadata and announce calldata against independent Foundry cast vectors, input checks, ETH, transfer and transferFrom parsing, unknown and short metadata, prepareTokenPayment calldata, scan detection with a stranger key as negative control).
* `PqSignatureScheme` gains `'ML-DSA-65'` and `'SLH-DSA-SHA2-192s'`. `createLocalPqVerifier({ allowBelow160 })`, `legacyLocalPqVerifier`, `PQ_SCHEME_SECURITY` (classical bits, NIST category, meets160), `DEFAULT_PQ_SCHEMES`, `PqBelow160Error`, type `PqSecurityOptions`.
* The new schemes have no placeholder scheme byte in `defaultPrecompileCalldata` (it throws for them). A precompile config without `encode` falls back to the local check with `unsupported-scheme`.
* Tests: `test/pq/verifier-160.test.ts` (6 tests: defaults, ML-DSA-65 and SLH-DSA-SHA2-192s verify and reject, opt-in, precompile refusal with no RPC call, encode requirement). The existing ML-DSA-44 verifier and pin tests now run with the opt-in.

Fixed (wallet kit, sweep on Base)

* `prepareSweep` sent `balance - gas * maxFeePerGas`. On OP Stack chains the node also requires the L1 data fee and the operator fee in the balance, so it refuses such a sweep on Base with "insufficient funds". On Base, OP Mainnet and their Sepolia testnets the kit now reads both from the `GasPriceOracle` predeploy (`getL1FeeUpperBound`, `getOperatorFee`; two `eth_call`) and leaves twice the L1 fee plus the operator fee. What the chain does not charge stays at the one-time address. A fee that cannot be read throws `StealthError` (`invalid-abi`). Other chains are unchanged. One test (fails on the old code).

Fixed (unusable RPC answers read as empty)

* `readRegistryEntry` (`/pq`) returned `null` ("not registered") for any answer shorter than 64 bytes, for example the `0x` of an `eth_call` to an address without code. When only the scheme 3 read failed that way, `resolveRecipient` fell back to scheme 1 with the reason "no scheme 3 key registered" although the recipient has a scheme 3 key, and `migrateToHybrid` reported `new` without the note that a registered key gets replaced. It now throws `StealthError` (`invalid-abi`). An empty entry is 64 bytes and still gives `null`. Behaviour change: on a chain without the registry these calls throw instead of reporting an unregistered recipient. One test (fails on the old code).
* `readBalancesWithDecoys` read an `eth_getBalance` answer of `""` or `[]` as a balance of 0, and an answer of `null` or `"0x"` for one address threw a raw error and lost the balances of all the others. Such an answer is now `null` in `balances` with a message in `errors` for that address only. Two tests (one fails on the old code).
Fixed (RPC errors)

* `httpRpc` dropped the JSON-RPC `code` and `data`, and on HTTP 4xx or 5xx the node's message as well. `scanPayLink` over an RPC URL or the default RPC then threw `PayLinkScanError` where it should have backed off (code -32005 without a "rate limit" message) or halved the page (a range refusal sent with HTTP 400). Errors now carry `status`, `code` and `data`, and the message includes the node's text.
* `getCodeFromProvider` turned a `null` or malformed `eth_getCode` answer into `0x`, so `checkRecipientPoisoning` and the wallet kit's `prepareSweep` reported an unread recipient as having no delegate. It now throws.

Fixed (pay links)

* `payLinkChain` looked names up with `in` and a plain index, so `constructor` and `__proto__` (from a link's `c=`, in any case) returned `Object` or `Object.prototype` as the chain instead of Ethereum: `parsePayLink().chain.id` was `undefined`, `buildPayLink` wrote `c=undefined`, and `payLinkScanFilter` and `payLinkScanStart` threw a `TypeError`. Both lookups now take own names only. One test (fails on the old code).

Fixed (dual finish and compliance export)

* `DualFinishTracker.submitViaRelayerOrFallback` submits a payment at most once per tracker. Before, a double click sent two relay calls, a submitted or confirmed payment was relayed again, and the own-wallet fallback still ran when the payment confirmed during a failed relay call. Now a concurrent call shares the running result, and a submitted or confirmed payment is returned with no relay or wallet call. A payment whose relay call failed can still be submitted again.
* `computeReceiptsRoot` and `buildComplianceBundle` give one root for one set of receipts. Before, several receipts of one transaction to one stealth address (for example ETH and USDC) gave a root that depended on input order, and the sort used `localeCompare`, so a Danish or Norwegian locale could give another root. In other cases the root is unchanged.
* Tests: `test/whale-compliance-recovery.test.ts`.
Fixed (RPC gateway)

* `RpcGateway` rejected `safe` and `finalized` blocks more than `maxHeadLag` (64) blocks behind the head as stale and rested every node that returned one. A finalized block normally trails by 64 blocks or more, so the call failed on healthy nodes. The lag rule now covers only `eth_blockNumber` and the `latest` block.
* `RpcGateway` kept the first hash seen for any block, so after an ordinary reorg near the tip it rejected honest nodes. A hash is now held fixed only for blocks at least 64 below the highest head seen. Tests: `test/rpc-gateway-finality-reorg.test.ts`.
Fixed (storage guards, saved payments hidden after one failed write)

* `guardStorage` (used by `createStealthWalletKit`), `safeLocalStorage` and `safeIndexedDB` stopped reading the storage after the first failure, so one write over quota made every value saved by an earlier session read as `null`: `payments()` could return an empty list, and `sync()` could start again from `startBlock`. Reads now still go to the storage; values written or removed in this session win, and a value read earlier is served if reads fail too. As before, nothing more is written after the first failure. The saved data was not lost: a reload showed it again.
* `safeIndexedDB` treated a write as saved when its request succeeded. An abort at commit (over quota) went unnoticed, so the kit could save its cursor without the payments before it, and the next session would skip them. It now waits for the commit. Test: `test/safe-storage-regression.test.ts` (7 tests, 6 fail on the old code).

Fixed (missed payments near the chain head)

* `scanPayLink` and the wallet kit's `sync()` read up to the chain head and never read those blocks again. When the node answering `eth_getLogs` was a little behind (it may return the logs it has and no error), or a reorg replaced the last blocks, a payment there was never found by later scans. Both now read the last blocks before the cursor again: 3 minutes of blocks on that chain, at least 64 (new option `rereadBlocks`, 0 turns it off). The cursor never moves back and a payment is returned once. Both also update the block, transaction hash and log index of a payment a reorg moved; `prepareSweep` needs the block. The funds were not lost: a scan from an earlier block finds the payment.
* `isRangeTooLargeError` is false for "block range extends beyond current head block", the answer of current geth to a node behind the head. It was read as a too large range, so the page was halved down to 1 block and that size stayed in the cursor: later scans read 1 block per request. A saved page size below 3 is now dropped and learned again, so those cursors get the full re-read too.

Fixed (RPC gateway failover)

* `RpcGateway` ended a request with an error when one node could not serve it (method not supported, internal error, `header not found`, `missing trie node`), even with healthy nodes left. It now asks the next node, and does not rest the first one. Reverts and other errors about the call itself are still thrown at once with their code. When every node fails this way, the error is an `RpcGatewayError` that lists each node's code and message. `test/rpc-gateway-node-errors.test.ts`: 17 tests, 11 fail on the old code.
Fixed (wallet kit, chain of the stored scan state)

* Any failed `eth_chainId` read (a timeout, a disconnect, an empty answer) was treated as "provider without `eth_chainId`" and switched the kit to a separate storage scope: `payments()` returned an empty list and `sync()` started again from `startBlock`. The error is now thrown. Only a provider that says it lacks the method (code -32601 or 4200, or the usual "method not found" texts) still uses the unknown-chain scope; pass `chainId` for a provider that fails in another way.
* A network switch during `sync()` could store one chain's head as the other chain's cursor. After a switch from Base to Ethereum the cursor was millions of blocks ahead, and payments in between were not found by later syncs. The chain is now read before the head and checked again before each page is stored (one more `eth_chainId` per page, none with `chainId` set); on a switch `sync()` throws, keeps the pages already stored, and the next call resumes. Cursors already moved too far are not repaired. Tests: `test/pq/wallet-kit-chain-scope.test.ts`.

Fixed (stealth scanner, security)

* `scanPayLink` lost `metadataConflict` once an address had `MAX_ANNOUNCEMENTS_PER_ADDRESS` (64) stored announcements with the same metadata: 64 forged copies from different callers ahead of the sender's announcement hid the real one, and the payment came back with the forged token and amount and no flag. The first conflicting announcement now replaces the last stored copy, in `scanPayLink` and in `scanAnnouncements` (which set the flag but did not list the conflicting announcement). The cap and the cursor format are unchanged. A saved cursor that already lost a conflict does not get it back when resumed: scan again without the cursor. Tests: `test/scan-replay-conflict.test.ts` (4 new, all fail on the old code).
* `scanAnnouncements` (scheme 1) kept the first announcement per stealth address and dropped the rest, so a copy announced with other metadata (a different token or amount, for example front-run from the public announce tx) disappeared without a trace, and when the copy came first the real token payment was the one lost. In the 0.6.0 minor result-shape addition, each `ScannedPayment` now includes `announcements` (distinct `(metadata, caller)` pairs in input order, capped at `MAX_ANNOUNCEMENTS_PER_ADDRESS = 64` per stealth address to bound memory under spam) and `metadataConflict` (parity with `scanLog` in `/pq`, PR #26; still flips `true` if conflicting metadata arrives after the cap). API semantics: top-level fields reflect the first matching log in input order (which may be a front-run copy), so callers must inspect `metadataConflict` / `announcements` and verify the on-chain balance before trusting top-level payment metadata. `scanPayLink` preserves distinct announcements across pages using an O(1) `Set` of `address|metadata|caller` keys with the same per-address cap, and its `onProgress` `found` still counts stealth addresses. New exports: `MAX_ANNOUNCEMENTS_PER_ADDRESS`, type `ObservedAnnouncement`. Test: `test/scan-replay-conflict.test.ts` (6 tests).
* `readBalancesWithDecoys`: the decoys were the first `decoysPerAddress * real.length` candidates of the list, so two reads of different real addresses with the same candidate list sent identical decoys, and the set difference of the two reads was exactly the real addresses (intersection attack). Every candidate is now queried on every call, so the queried set is the candidate list plus the real addresses and does not depend on which real address is read, as long as the real addresses are in the list or are always read together. When there are fewer candidates than the minimum, the fill addresses are derived from the candidate list (SHA-256) instead of fresh random addresses, so repeated reads send the same fill. `decoysPerAddress` is now a minimum. An injected `randomAddress` that returns fresh addresses on each call brings the fill linkability back. Limit: a read of a real address that is not in the candidate list, when that address is not read every time, still adds a new address to the set. Affects npm 0.5.2 and GitHub `main` 0.6.0 (not published to npm). Reported by akuma, 16 Dec 2026. (PR #17)
* `readBalancesWithDecoys` follow-up from the CodeRabbit review of PR #17: fill addresses derived from public inputs alone could be recomputed by the RPC, which could then remove them from a single padded read. Fill is now HMAC-SHA-256 keyed with a new optional `fillSeed`, a secret the wallet keeps across reads, over the complete candidate list and the fill index. A read that needs fill and has neither `fillSeed` nor `randomAddress` throws before any request. The derivation input is the complete candidate list including the real addresses, so on a short pool the fill no longer depends on which candidate is read. An injected `randomAddress` that keeps returning duplicate, real or candidate addresses now fails with an error after 64 rejected outputs instead of looping. Behaviour change: callers that relied on default fill must pass `fillSeed` or enough candidates.
* Tests: three negative tests that fail on the old code (intersection of two reads, candidate order, stable fill) and one test for full pool use and padding.
* `scanAnnouncement` no longer throws on a malformed ephemeral public key: without `pSpend` it returns `{ match: false, reason: "malformed ephemeral key" }`, and with `pSpend` (spend-key derivation) it throws the new `MalformedEphemeralKeyError` and never returns a key. `scanAnnouncements` still skips such logs. A caller that loops over logs with `scanAnnouncement` and `pSpend` must catch `MalformedEphemeralKeyError` (JSDoc and README, "Malformed keys"). Negative vectors: `test/negative-ephemeral-keys.test.ts` (issue #7).
* `deriveStealthAddress` (and so `preparePayment` and `prepareTokenPayment`) throws the new `MalformedMetaAddressError` when the meta-address is not two valid compressed secp256k1 keys, instead of the plain error from `parseMetaAddress` or `@noble/curves`. The original message follows the `malformed meta-address: ` prefix and the original error is the `cause`. The same vectors are tested as the spend key and as the view key of a meta-address.


Fixed (pq scanner)

* `scanAnnouncement` and `scanAnnouncements` (`/pq`) skip an announcement object with no `metadata` field, like empty metadata (PR #40). Before, a plain JavaScript caller got a TypeError and one such item stopped the batch. The same change is prepared for erc8441-ts.

Changed (stealth scanner)

* `readBalancesWithDecoys`: the default decoy shuffle now uses `crypto.getRandomValues` (new export `secureRandom`) instead of `Math.random`, so the position of the real address among decoys cannot be predicted. The `random` option still overrides it for tests. (PR #16)

Docs

* Multi-RPC scan example: `examples/multi-rpc.ts` (`multiRpc`, failover on rate limits, 5xx and network errors, lowest head across providers) with `test/multi-rpc.test.ts`, and a section in INTEGRATION.md and README. An example only, not exported from the package. (PR #10)

Added (experimental)

* `@ephmoney/stealth-receive/experimental`: proof of concept of anonymous, rate limited credits for ERC-5564 scanning. Blind BLS signatures on BLS12-381 (`@noble/curves`): a client obtains N unlinkable credits per epoch, a scan-only proxy in front of the RPC verifies and burns one per request without learning which account it came from. Not audited, not production. See `docs/ANON-RPC-CREDITS.md`. (PR #11)

Docs and release

* Reproducible release: `scripts/release-reproducible.sh` builds from an exact commit and writes COMMIT and SHA256SUMS, described in docs/REPRODUCIBLE-RELEASE.md (PR #18).
* README: "Try to break it" section, security reports for public credit only (PR #20).
* RELEASES.md: the sha256 of every published npm tarball, linked from the README (PR #21).

## 0.5.2 (not yet published; tag v0.5.2)

Added

* Verified read path helpers for an EIP-1193 client that returns only verified answers (for example Colibri in hybrid mode): `readVerifiedAnnouncementLogs` reads older blocks as verified logs and the newest window in small completeness-checked chunks, and reports a failed chunk in `failures` instead of counting it complete; `readBalancesWithDecoys` shuffles the real address among decoys for balance reads (PR #4).
* PQ verifier: `pinnedCodeHashes` pins a system verifier by the keccak256 of its runtime code, not by address alone; the code is read on every check, an unpinned code hash falls back with `fallbackReason: 'unpinned-codehash'`, and `verifierCodeHash(code)` computes the value to pin (PR #13).

Fixed

* Security: the PQ verifier looked the signature scheme up in a plain object, so a scheme name that exists on Object.prototype (`toString`, `constructor`, `valueOf`, `hasOwnProperty` and others) reached an inherited function and `localPqVerifier.verify` returned a truthy `valid` for it. The lookup tables now have a null prototype and are read with `Object.hasOwn`, an unknown scheme is `valid: false`, `supports` is false for it, and a result counts as valid only when it is the boolean `true` (also for a custom fallback verifier). `defaultPrecompileCalldata` throws on an unknown scheme. Reported by a user of 0.5.1. (PR #14)
* Tests: regression tests for `__proto__`, `constructor`, `toString`, `valueOf`, `hasOwnProperty` and three more inherited names, on the local and the precompile path.

Docs and CI

* SOUNDNESS.md: double sealing, threat model and 13 invariants (PR #6).
* CI: GitHub Actions workflow (`npm ci`, typecheck, `test:offline`, build) and CLAUDE.md contributor rules (PR #8); release-check workflow (pack, changelog, tarball import) and AGENTS.md (PR #12).
* README: Measured gas (receipt) table, every row with its transaction and the commit that recorded it (PR #9).
* TASKS.md: task queue for scheduled Claude Code runs (commit 098eb5d, no PR).

## 0.5.1 (2026-12-11)

Added

* `scanPayLink` option `onRateLimit` (type `ScanPayLinkRateLimit`): called before every backoff pause with the method, attempt, pause, whether it will retry, the RPC message, the last block fully read and the head. With `onProgress` (per page, checked up to block n of head) a wallet can show scan status instead of silence while a public RPC rate limits.

Fixed

* `masterKeyFromSignature` (scheme 3) normalizes `s` to low-S before HKDF and rejects `r` or `s` outside `[1, n - 1]`. Before, the two malleable forms of one signature (`s` and `n - s`, which some wallets and libraries return) derived two different key sets, so a user could lose sight of payments after switching wallet (bug bounty 8441-01, 11 Dec 2026). Low-S signatures, what RFC 6979 wallets return, derive the same keys as 0.5.x. New `legacyMasterKeyFromSignature` and `masterKeyCandidatesFromSignature` expose the pre-fix twin of a high-S signature, and the wallet kit's `unlock(sig, { registeredMetaAddress })` opens that twin only when it is what the registry holds.
* Scan batches (`scanPqLogs`, `scanHybridLogs`, scheme 1 `scanAnnouncements`) no longer throw on a log whose `blockNumber` or `logIndex` is not an integer (`1.5`, `'12.5'`): the field reads as `null` (new export `safeLogNumber`), and a malformed scheme 1 amount reads as `null`.
* `scanAnnouncements` (scheme 1) returns a replayed ERC-5564 Announcement once. The Announcer is permissionless, so anyone can re-emit a payment's announcement, and overlapping `eth_getLogs` pages can return one log twice; before, each matching log became one payment, so a wallet summing the result overstated what it received. Deduplicated by stealth address, as the scheme 3 scanners already do (bug bounty report of 8 Dec 2026).

## 0.5.0 (2026-12-09)

Hybrid by default. Every 0.4.0 export is kept.

Added

* Hybrid receive, ERC-8441 scheme 3 first and ERC-5564 scheme 1 as the fallback (`/pq`): `generateHybridKeys`, `classicKeysFromMaster`, `classicKeysFromPrivate`, `buildHybridRegistration` (scheme 1 then scheme 3 `registerKeys`, or `commitKeys`), `migrateToHybrid` (one call for an existing scheme 1 user: derive scheme 3 keys, read the registry, return the registration, idempotent), `resolveRecipient` and `prepareHybridPaymentTo` (payer reads ERC-6538 or an ERC-8441 commitment and uses scheme 3 when a valid scheme 3 key exists, scheme 1 otherwise, with the reason), `prepareHybridPayment`, `recipientFromMetaAddress`, `schemeOfMetaAddress`, `readRegistryEntry`, `hybridAnnouncementLogFilter` (one eth_getLogs request for both schemes), `scanHybridLogs` (both schemes in one pass, one result per scheme and address), `CLASSICAL_ONLY_NOTE`. Nothing signs or sends.
* `createStealthWalletKit` is hybrid by default: `unlock` also returns `classicMetaAddress` and `registerTxs`, `sync` and `prepareSweep` cover both schemes, new `prepareSendTo({ registrant })` and `migrate()`. `schemes: [3]` restores scheme 3 only, `unlock(signature, { classicKeys })` keeps an existing user's scheme 1 keys.
* Tests: 30 hybrid tests (mock chain with an ERC-6538 registry and a commitments contract), and `test/conformance` runs the erc8441-ts conformance suite (19 cases) against the byte API and the hybrid scan path when erc8441-ts is checked out beside this repo.

Changed

* Kit `KitPayment` gains `schemeId` and `discovery`; payments stored by an earlier kit without `schemeId` are read as scheme 3. `PreparedSweep` gains `schemeId`. `SyncResult` gains `labels` (`label` is unchanged and is the scheme 3 label). `prepareSend` returns `PreparedHybridPayment`, a superset of `PreparedPqPayment` (adds `schemeId`, `discovery`, `note`, `fellBack`). All additions are new fields; code written against the 0.4.0 kit keeps compiling.
* Default behaviour of the 0.4.0 kit: `createStealthWalletKit` now uses `schemes: [3, 1]`, so `unlock` also derives scheme 1 keys from the same signature and `sync` also finds scheme 1 payments. Pass `schemes: [3]` to keep the 0.4.0 behaviour. The kit's `eth_getLogs` filter now carries two scheme topics (`topics[1]` is an array). This is standard JSON-RPC.

Honesty: scheme 3 protects discovery. Spending from a one-time address stays ECDSA, and scheme 1 payments keep classical-only discovery privacy.

## 0.4.0 (2026-12-08)

Additive release. Every 0.3.0 export is unchanged.

Added

* `createStealthWalletKit`, `memoryStorage` (`/pq`): a wallet kit for ERC-8441 scheme 3 receive. `unlock(signature)` derives keys and returns the meta-address, URI and unsigned registration (and optional commitment) tx; `sync()` scans from a stored cursor, halves refused eth_getLogs ranges and persists after every page; `prepareSweep` re-derives the one-time key from the on-chain announcement, checks the destination for EIP-7702 poisoning and uses eth_estimateGas, never 21000; `lock()` zero-fills keys. Storage holds no key material. Plan in INTEGRATION.md.
* `createPqReceiver(keys)`, `createReceiver(keys)`, `Receiver` (`/pq`): a key-holding receiver handle. Keys are parsed and expanded once (one ML-KEM keygen) and reused by every scan; `close()` zero-fills spending_sk, viewing_ec and the ML-KEM decapsulation key, and any later call throws. `scanPqLogs` and `receivePqWithLabel` accept a Receiver (add `withKeys: true` for one-time private keys). Same `createReceiver` as erc8441-ts. Existing key-object and scanner calls are unchanged.
* `receivePqWithLabel`, `honestPqLabel`, `PQ_LABEL_TEXT` (`/pq`): one scheme 3 receive flow with an honest label. Discovery is post-quantum hybrid, spending stays ECDSA unless the sweep destination is a reviewed post-quantum-only account under Post-Quantum Account Facts (ERCs PR 2327).
* `selectPqVerifier`, `localPqVerifier`, `precompilePqVerifier`, `DEFAULT_PQ_VERIFIER_FLAGS` (`/pq`): PQ signature verification behind one interface, ready for a post-fork precompile (EIP-8288 / leanPCS), feature flag `eip8288Precompile` off by default, falls back to the current JavaScript path, cross-checks while the fork is a draft.
* `readPqAccountFacts`, `labelPqAccount`, `PQ_ACCOUNT_INTERFACE_ID` (`/pq`): the Account Facts tracker procedure, same code as erc8441-ts. Tests replay anvil answers recorded against 7702-receive's PrivateReceive7702.

## 0.3.0 (2026-12-07)

Additive release. Every 0.2.0 export is unchanged.

Added

* `scanPayLink` handles capped public RPCs: when eth_getLogs is refused with "block range too large", "too many results" or a similar message, the page is halved and the same block retried; the accepted size is kept in the cursor (`PayLinkScanState.pageSize`, optional, so older cursors still load) and `result.shrunk` counts the halvings. A 1 block page that is still refused throws `PayLinkScanError` with the progress. New `isRangeTooLargeError`. Offline tests on a mocked capped RPC.
* EIP-7702 address poisoning check: `checkRecipientPoisoning`, `classifyRecipientCode`, `parseDelegation`, `getCodeFromProvider`, `KNOWN_POISONING_DELEGATES`, `POISONING_WARNING`, `POISONING_LIST_SOURCE`. Same API as erc8441-ts 0.2.0.

* Pay links, byte-compatible with eph.money/r: `buildPayLink`, `parsePayLink`, `parsePayLinkAmount`, `payLinkChain`, `PAY_LINK_CHAINS`, `PAY_LINK_HOST`, `PAY_LINK_MAX_ETH`, `PAY_LINK_NOTE_MAX`. Main entry, Node 18 compatible, no new dependency. Tests check them against vectors from the live /r bundle.
* Pay-link scan settings, the same as eph.money/r-scan: `PAY_LINK_SCAN` (Announcer, scheme id, topics, public RPC, eth_getLogs span, look-back, fixed start and the checked Announcer creation block for `eth`, `base`, `arb`, `rh`), `payLinkScanConfig`, `payLinkScanStart`, `payLinkScanFilter`, `payLinkScanPages`, `PAY_LINK_SCAN_MAX_PAGES`. Tests check them against the live /r-scan bundle and run an offline pay link, pay and scan round trip.
* `scanPayLink(link, keys, rpc?, opts?)`: scans the pay link's chain in one call with the /r-scan settings and pages (default public RPC through `httpRpc`), returns the payments with their spend keys and a JSON-safe cursor (`PayLinkScanState`, no private key) to resume at `lastBlock + 1`. Rate limits (HTTP 429, -32005) back off exponentially and, when they last, stop with `stoppedBy: "rateLimit"` and the progress kept; other RPC errors throw `PayLinkScanError` with the progress. Also `isRateLimitError`, `payLinkScanRecipient`. Offline tests on a mocked RPC and a mocked fetch.

Fixed

* Test: the "wrong view tag" check used a fixed `0x00` tag and failed in 1 of 256 runs, when the random payment's real tag was `0x00`. It now uses a tag that always differs.

## 0.2.0 (2026-12-04)

Additive release. Every 0.1.0 export is unchanged.

Added

* ERC-8441 scheme 3 (hybrid ML-KEM-768 + secp256k1) in a new entry point, `@ephmoney/stealth-receive/pq`. It is the erc8441-ts reference code and passes its official vectors. Hex-string helpers on top: `generatePqKeys` (from a master, a wallet signature or fresh randomness), `masterKeyFromSignature`, `KEY_DERIVATION_MESSAGE`, `preparePqPayment`, `pqAnnouncementLogFilter`, `createPqScanner`, `scanPqLogs`. Byte-level API as in the reference (`deriveKeys`, `generateStealthAddress`, `createScanner`, `scanAnnouncement`, `computeStealthKey`, `selectSuite`, ...).
* ERC-8441 section 4 registry commitment, exported from the main entry (Node 18 compatible): `encodeCommitKeys`, `encodeCommitHash`, `encodeCommitmentOf`, `encodeRegisterCommitment`, `buildCommitKeysTx`, `buildCommitHashTx`, `commitmentOfBytes`, `readCommitment`, `fetchCommittedBytes`, `parseCommittedLog`, `committedLogFilter`, `verifyCommitment`, `assertCommitmentMatches`, `httpRpc`, `COMMITMENTS_SEPOLIA`, `COMMITTED_TOPIC`.
* `/pq`: `verifyCommittedMetaAddress` (hash check plus the section 2.2 checks) and `resolveCommittedMetaAddress` (read the commitment, take the bytes from the log or another source, verify).
* Tests: the reference suite (140 tests), wallet-layer tests, offline commitment tests, and a read-only roundtrip against the live Sepolia contract.

Changed

* New runtime dependency `@noble/post-quantum`, loaded only by the `/pq` entry. `/pq` needs Node 20.19 or newer; the main entry still supports Node 18.
* `files` now ships `CHANGELOG.md`.

## 0.1.0 (2026-12-01)

* ERC-5564 scheme 1 and ERC-6538 stealth receiving: keys, meta-address, derive, announce, scan.
