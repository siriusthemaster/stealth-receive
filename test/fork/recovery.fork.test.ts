// A-438, rule adopted from z0r0z/tacit PR 495: wallet recovery from empty local state.
//
// On a local anvil mainnet fork, a sender pays a receiver (scheme 1 and scheme 3) and a decoy over 2000+ blocks,
// through the canonical Announcer that already exists on mainnet. Then, with no cache, no cursor and no stored
// stealth keys, the receiver wallet signs KEY_DERIVATION_MESSAGE again, re-derives both key sets and scans
// every Announcer log from the fork block on. It must recover every payment it was sent and nothing else.
// A foreign wallet (another dev account that never received anything) must recover 0.
//
// Run: npm run test:fork  (needs anvil; FORK_URL overrides the public mainnet RPC; skipped with SKIP_LIVE=1)
import test from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "@noble/curves/secp256k1";
import { ANNOUNCER, announcementLogFilter, preparePayment, publicKeyToAddress, scanAnnouncements } from "../../src/index.js";
import { KEY_DERIVATION_MESSAGE, generateHybridKeys, pqAnnouncementLogFilter, preparePqPayment, scanPqLogs } from "../../src/pq/index.js";
import { DEV, anvilMissing, getLogsPaged, mine, prng, send, startFork, type Rpc } from "./anvil.js";

const MIN_BLOCKS = 2000;
const skip = process.env.SKIP_LIVE === "1" ? "SKIP_LIVE=1" : anvilMissing() ?? false;

const [SENDER, RECEIVER, FOREIGN, DECOY] = DEV;
const utf8Hex = (s: string) => "0x" + Buffer.from(s, "utf8").toString("hex");

/** Restore both key sets from the wallet alone: one personal_sign of the fixed message. */
async function walletKeys(rpc: Rpc, account: string) {
  const signature: string = await rpc("personal_sign", [utf8Hex(KEY_DERIVATION_MESSAGE), account]);
  return generateHybridKeys({ signature });
}

const addrOfPriv = (priv: string) => publicKeyToAddress(secp256k1.ProjectivePoint.fromHex(secp256k1.getPublicKey(priv.replace(/^0x/, ""), true))).toLowerCase();

test("A-438 recovery from empty state on an anvil mainnet fork after 2000+ blocks", { skip, timeout: 600_000 }, async () => {
  const fork = await startFork();
  try {
    const { rpc, forkBlock, chainId } = fork;
    assert.equal(chainId, 1, "fork must be Ethereum mainnet");
    assert.notEqual(await rpc("eth_getCode", [ANNOUNCER, "latest"]), "0x", "canonical Announcer must exist at the fork block");

    // Sender side: it knows only the public meta-addresses. These key objects are dropped after sending.
    const sentTo = { receiver: await walletKeys(rpc, RECEIVER), decoy: await walletKeys(rpc, DECOY) };
    const plan: Array<{ who: "receiver" | "decoy"; scheme: 1 | 3 }> = [];
    for (let i = 0; i < 6; i++) plan.push({ who: "receiver", scheme: 1 }, { who: "receiver", scheme: 3 });
    for (let i = 0; i < 4; i++) plan.push({ who: "decoy", scheme: 1 }, { who: "decoy", scheme: 3 });
    const rand = prng(438);
    plan.sort(() => rand() - 0.5);

    const expected = new Map<string, { scheme: 1 | 3; amount: bigint; block: number }>();
    for (const [i, p] of plan.entries()) {
      await mine(rpc, 80 + Math.floor(rand() * 50));
      const amount = 10n ** 15n * BigInt(i + 1);
      const keys = sentTo[p.who];
      const prepared = p.scheme === 1
        ? preparePayment({ metaAddress: keys.classic!.metaAddress, amountWei: amount })
        : preparePqPayment({ metaAddress: keys.pq.metaAddress, amountWei: amount });
      await send(rpc, { from: SENDER, ...prepared.sendTx });
      const r = await send(rpc, { from: SENDER, ...prepared.announceTx });
      if (p.who === "receiver") expected.set(prepared.stealthAddress.toLowerCase(), { scheme: p.scheme, amount, block: Number(r.blockNumber) });
    }
    const head0 = Number(await rpc("eth_blockNumber"));
    await mine(rpc, Math.max(0, forkBlock + MIN_BLOCKS + 1 - head0) + 50);
    const head = Number(await rpc("eth_blockNumber"));
    const from = forkBlock + 1;
    assert.ok(head - from + 1 >= MIN_BLOCKS, `range ${from}..${head} must span ${MIN_BLOCKS}+ blocks`);

    // Receiver side, empty local state: only the wallet signs, then a full paged scan from the fork block.
    async function recover(account: string) {
      const keys = await walletKeys(rpc, account);
      const s1 = await getLogsPaged(rpc, announcementLogFilter({ fromBlock: from, toBlock: head }), from, head);
      const s3 = await getLogsPaged(rpc, pqAnnouncementLogFilter({ fromBlock: from, toBlock: head }), from, head);
      const p1 = scanAnnouncements(s1.logs, keys.classic!);
      const p3 = scanPqLogs(s3.logs, { trackingKey: keys.pq.trackingKey, metaAddress: keys.pq.metaAddress, masterKey: keys.pq.masterKey });
      return { s1, s3, p1, p3 };
    }

    const mine1 = await recover(RECEIVER);
    const announcements = mine1.s1.logs.length;
    assert.equal(announcements, plan.length, "every announcement in range is read");
    const recovered = new Map<string, { scheme: 1 | 3; priv: string; amount: bigint | null }>();
    for (const p of mine1.p1) recovered.set(p.stealthAddress.toLowerCase(), { scheme: 1, priv: p.stealthPrivateKey, amount: p.asset ? BigInt(p.asset.amount) : null });
    for (const p of mine1.p3) recovered.set(p.stealthAddress.toLowerCase(), { scheme: 3, priv: p.stealthPrivateKey!, amount: p.amountWei });

    assert.equal(recovered.size, expected.size, "recovers every payment, no more");
    for (const [addr, e] of expected) {
      const got = recovered.get(addr);
      assert.ok(got, `payment to ${addr} recovered`);
      assert.equal(got.scheme, e.scheme);
      assert.equal(got.amount, e.amount, "announced amount");
      assert.equal(BigInt(await rpc("eth_getBalance", [addr, "latest"])), e.amount, "funds are at the stealth address");
      assert.equal(addrOfPriv(got.priv), addr, "recovered key controls the stealth address");
    }

    const foreign = await recover(FOREIGN);
    assert.equal(foreign.p1.length + foreign.p3.length, 0, "foreign wallet keys recover 0 payments");

    const blocks = expected.size ? [...expected.values()].map((e) => e.block) : [];
    console.log(
      "A-438 RESULT " +
        JSON.stringify({
          repo: "stealth-receive",
          chainId,
          forkBlock,
          scanRange: [from, head],
          blocksScanned: head - from + 1,
          announcements,
          scheme1Announcements: plan.filter((p) => p.scheme === 1).length,
          scheme3Announcements: mine1.s3.logs.length,
          getLogsPages: mine1.s1.pages + mine1.s3.pages,
          sentToReceiver: expected.size,
          recovered: recovered.size,
          recoveredScheme1: mine1.p1.length,
          recoveredScheme3: mine1.p3.length,
          receiverPaymentBlocks: [Math.min(...blocks), Math.max(...blocks)],
          foreignRecovered: foreign.p1.length + foreign.p3.length,
        }),
    );
  } finally {
    fork.stop();
  }
});
