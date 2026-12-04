# @ephmoney/stealth-receive

Zero-backend TypeScript kit for **ERC-5564** (scheme 1, secp256k1 + view tags) and **ERC-6538** stealth meta-addresses. Wallets and AI agents can add private receiving in about ten minutes, with no server of yours in the path.

Stealth hides the link to the receiver. The sender, the amount and the time stay visible on-chain. This is not a mixer and funds are not pooled.

## 10-minute quickstart

### 1. Install

```bash
npm install @ephmoney/stealth-receive
```

### 2. Recipient: make a reusable receive address

```ts
import { generateStealthKeys, metaUri } from "@ephmoney/stealth-receive";

const keys = generateStealthKeys();
// Share only the public meta-address, never pSpend / pView.
const share = metaUri(keys.metaAddress);
// st:eth:0x02…   (66-byte spend pubkey || 66-byte view pubkey)
```

Store `keys.pSpend` and `keys.pView` the same way you store other wallet secrets. The public `keys.metaAddress` is safe to put on a website, an invoice, or a one-line site embed.

### 3. Sender: pay to a fresh one-time address

```ts
import { preparePayment } from "@ephmoney/stealth-receive";

const pay = preparePayment({
  metaAddress: "st:eth:0x02…",
  amountWei: 10n ** 16n, // 0.01 ETH
});

await wallet.sendTransaction(pay.sendTx);       // ETH to pay.stealthAddress
await wallet.sendTransaction(pay.announceTx);   // ERC-5564 Announcer, no value
```

`announceTx.to` is the canonical Announcer at `0x55649E01…`, the same contract already deployed on Ethereum, Base, Arbitrum One and Robinhood Chain.

### 4. Recipient: scan announcements on a public RPC

```ts
import {
  announcementLogFilter,
  scanAnnouncements,
} from "@ephmoney/stealth-receive";

const logs = await provider.request({
  method: "eth_getLogs",
  params: [announcementLogFilter({ fromBlock: 19_000_000, toBlock: "latest" })],
});
const mine = scanAnnouncements(logs, keys);
// mine[i].stealthAddress, mine[i].stealthPrivateKey, mine[i].amount
```

No ephemeral server is required. Any public RPC that serves `eth_getLogs` is enough. Optionally look up the same meta-address on the ERC-6538 Registry (`encodeMetaOf`, `encodeRegisterKeys`).

## What this package does

| Function | Who uses it |
|---|---|
| `generateStealthKeys`, `parseMetaAddress`, `metaUri` | Recipient, to create or parse an ERC-6538 scheme-1 meta-address |
| `deriveStealthAddress`, `preparePayment` | Sender, to derive the one-time address and build announce + send txs |
| `scanAnnouncement`, `scanAnnouncements`, `parseAnnouncementLog` | Recipient, to find and open payments from Announcer logs |
| `ANNOUNCER`, `REGISTRY`, `ANNOUNCEMENT_TOPIC` | Both, talking to the canonical contracts |

Scheme: ERC-5564 scheme 1 (secp256k1, compressed 33-byte keys, view tag = first byte of `keccak256(compressed ECDH secret)`).

## Develop locally

```bash
cd /workspace/ephemeral-stealth-sdk
npm install
npm run typecheck
npm test
npm run build
```

