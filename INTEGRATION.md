# One-day ERC-8441 receive integration (wallet kit)

`createStealthWalletKit` from `@ephmoney/stealth-receive/pq` is the whole receive side of ERC-8441 scheme 3 behind six calls. The wallet keeps every signature and every send. The kit only reads the chain and returns unsigned transactions.

This document is a plan for a wallet team to ship it in one working day. It is not a security review; the kit and the scheme have not been audited.

## What the kit does

| Call | What it does | Chain reads |
| --- | --- | --- |
| `keyRequest()` | The message to ask the user to sign. Same text every time. | none |
| `unlock(signature)` | Derives the scheme 3 keys from the signature, opens a key handle, returns the meta-address, the `st:eth:` URI and an unsigned registration tx (plus a commitment tx if `commitmentsRegistry` is set). | none |
| `sync()` | Scans new Announcer logs from the stored cursor, halves the page when the node refuses a range, stores progress after every page, returns only new payments. | `eth_blockNumber`, `eth_getLogs` |
| `payments()` | Everything found so far, from storage. | none |
| `prepareSend({ metaAddress, amountWei })` | Pays someone else: two unsigned txs (send, announce). Needs no keys. | none |
| `prepareSweep(payment, { to? })` | Re-derives the one-time key from the announcement on chain, checks the destination for EIP-7702 poisoning, reads balance, fee and `eth_estimateGas`, returns the key and an unsigned type-2 tx that moves everything minus the fee. | `eth_getLogs` (one block), `eth_getCode`, `eth_getBalance`, `eth_gasPrice`, `eth_estimateGas` |
| `lock()` | Zero-fills the keys. `sync` and `prepareSweep` throw until the next `unlock`. | none |

Storage holds public data only: the cursor, the accepted page size and the found payments (address, block, tx hash, amount). No key, tracking key or one-time key is ever written. Tests check this.

## Morning: wire it (2 to 3 hours)

```ts
import { createStealthWalletKit } from '@ephmoney/stealth-receive/pq';

const kit = createStealthWalletKit({
  provider,                 // any EIP-1193 provider for the chain
  storage,                  // { get, set }, sync or async: localStorage, chrome.storage, IndexedDB, a file
  account,                  // the wallet account; namespaces storage and is the default sweep destination
  startBlock,               // block of the user's registration, or the Announcer creation block
});

const sig = await wallet.signMessage(account, kit.keyRequest().message);
const { metaUri, registerTx, commitTx } = kit.unlock(sig);
```

1. Signature source. The keys are only as stable as the signature. Use it only with a deterministic signer (RFC 6979 ECDSA, which most software and hardware wallets use; check yours). If the wallet cannot promise that, derive a 32-byte seed in the keyring and call `generatePqKeys({ master })` plus `createPqReceiver` instead; the rest of the kit is the same.
2. Show `metaUri` on the Receive screen with a copy button and a QR code.
3. Registration is optional. `registerTx` puts the full 1250 bytes in the ERC-6538 registry (about 4.56M gas under Glamsterdam). `commitTx` stores a 32-byte commitment instead (about 160k gas). Let the user choose, show the gas from `eth_estimateGas`, never a fixed number.

## Midday: receive and sweep (2 hours)

```ts
const { newPayments, label } = await kit.sync();   // on unlock and on a timer while unlocked
const sweep = await kit.prepareSweep(newPayments[0]);
if (sweep.destination.warning) { /* show it and ask again */ }
const hash = await wallet.sendWithKey(sweep.privateKey, sweep.tx); // then drop privateKey
```

1. Call `sync()` on unlock and every block or minute while unlocked. Show the new payments in the activity list.
2. Sweep sends to the user's account by default. Pass `{ to }` for another address. The kit uses `eth_estimateGas`: after Glamsterdam a first transfer to an address with no history costs far more than 21000.
3. The private key in `PreparedSweep` is for one transaction. Import it into the signer for that transaction only.
4. Call `lock()` when the wallet locks.

## Afternoon: labels and tests (2 hours)

Show the label the kit returns, as is. Today it reads:

- Discovery: post-quantum hybrid (ML-KEM-768 + secp256k1). Linking this payment to you needs both broken.
- Spending: ECDSA (secp256k1). The one-time address is a normal key, not post-quantum.

Do not call the feature "quantum safe" or "post-quantum wallet". Discovery is hybrid. Spending is classical until the destination is a reviewed post-quantum-only account under Post-Quantum Account Facts (ERCs PR 2327).

Tests to copy: `test/pq/wallet-kit.test.ts` runs the kit against a mock chain that refuses ranges over 1000 blocks, prices a first transfer to a fresh address at 204,600 gas, and has a poisoned EIP-7702 destination. Point the same tests at your provider wrapper and your storage.

Conformance: the scheme 3 core under the kit passes all 19 cases of the ERC-8441 conformance suite in erc8441-ts (`conformance/`), the same suite namnc's Rust reference passes.

## Done checklist

- [ ] Signature or seed source is deterministic, documented in the code.
- [ ] Receive screen shows `st:eth:` URI and QR.
- [ ] Registration is optional and shows estimated gas.
- [ ] `sync()` runs on unlock and on a timer; resumes after a restart without duplicates.
- [ ] Sweep shows the poisoning warning when present and uses estimated gas.
- [ ] `lock()` is called on wallet lock.
- [ ] The label is shown as returned. No "audited" or "quantum safe" claims.
