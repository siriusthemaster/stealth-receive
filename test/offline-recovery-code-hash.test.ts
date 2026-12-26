import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, copyFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { verifyOfflineRecovery, inlineScripts, withUpdatedCspHash } from "../scripts/verify-offline-recovery.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const page = join(root, "recovery/offline-recovery.html");
const pin = join(root, "recovery/offline-recovery.sha256");

function scratch(): string {
  return mkdtempSync(join(tmpdir(), "offline-recovery-"));
}

test("offline recovery code hash: pinned SHA-256 matches the file and the verifier script passes", () => {
  const v = verifyOfflineRecovery();
  assert.equal(v.ok, true, JSON.stringify(v.results));
  const actual = createHash("sha256").update(readFileSync(page)).digest("hex");
  const pinned = readFileSync(pin, "utf8").trim().split(/\s+/)[0];
  assert.equal(pinned, actual);
  const out = execFileSync(process.execPath, ["scripts/verify-offline-recovery.mjs"], { cwd: root, encoding: "utf8" });
  assert.match(out, /verify-offline-recovery: OK/);
  assert.match(out, new RegExp(`sha256 ${actual}`));
});

test("offline recovery code hash: one flipped byte fails the pinned file hash", () => {
  const dir = scratch();
  const copy = join(dir, "offline-recovery.html");
  const html = readFileSync(page, "utf8");
  writeFileSync(copy, html.replace("Status: IDLE", "Status: IDLE."));
  const v = verifyOfflineRecovery({ file: copy });
  assert.equal(v.ok, false);
  assert.equal(v.results.find((r) => r.name === "file-sha256")?.ok, false);
  assert.throws(() =>
    execFileSync(process.execPath, ["scripts/verify-offline-recovery.mjs", "--file", copy], { cwd: root, encoding: "utf8", stdio: "pipe" }),
  );
});

test("offline recovery code hash: a modified inline script fails the CSP script-hash check", () => {
  const dir = scratch();
  const copy = join(dir, "offline-recovery.html");
  const html = readFileSync(page, "utf8");
  const tampered = html.replace("const amt = BigInt(amountWeiStr);", "const amt = BigInt(amountWeiStr); /* injected */");
  assert.notEqual(tampered, html);
  writeFileSync(copy, tampered);
  // Re-pin the file hash so only the CSP script hash can catch the script change.
  const rePin = join(dir, "offline-recovery.sha256");
  writeFileSync(rePin, `${createHash("sha256").update(readFileSync(copy)).digest("hex")}  offline-recovery.html\n`);
  const v = verifyOfflineRecovery({ file: copy, pinFile: rePin });
  assert.equal(v.results.find((r) => r.name === "file-sha256")?.ok, true);
  assert.equal(v.results.find((r) => r.name === "csp-script-hash")?.ok, false);
  assert.equal(v.ok, false);
});

test("offline recovery code hash: unsafe-inline or an external script is rejected", () => {
  const dir = scratch();
  const html = readFileSync(page, "utf8");
  const unsafe = join(dir, "offline-recovery.html");
  writeFileSync(unsafe, withUpdatedCspHash(html).replace(/script-src 'sha256-[^']+'/, "script-src 'unsafe-inline'"));
  assert.equal(verifyOfflineRecovery({ file: unsafe }).results.find((r) => r.name === "csp-script-hash")?.ok, false);

  const ext = join(dir, "ext.html");
  writeFileSync(ext, html.replace("</body>", '<script src="https://cdn.example/x.js"></script></body>'));
  const v = verifyOfflineRecovery({ file: ext });
  assert.equal(v.results.find((r) => r.name === "single-inline-script")?.ok, false);
});

test("offline recovery code hash: the page's own SHA-256 matches node:crypto and agrees with the CSP pin", () => {
  const html = readFileSync(page, "utf8");
  const scripts = inlineScripts(html);
  assert.equal(scripts.length, 1);
  const body: string = scripts[0].body;
  const fn = /function sha256Hex[\s\S]*?\n  \}\n/.exec(body)?.[0];
  assert.ok(fn, "inline sha256Hex present");
  const sha256Hex = new Function(`${fn}; return sha256Hex;`)() as (s: string) => string;
  for (const s of ["", "abc", "a".repeat(55), "a".repeat(56), "a".repeat(63), "a".repeat(64), "z".repeat(5000), body, "é ✓"]) {
    assert.equal(sha256Hex(s), createHash("sha256").update(s, "utf8").digest("hex"));
  }
  const cspB64 = /script-src 'sha256-([A-Za-z0-9+/=]+)'/.exec(html)?.[1];
  assert.ok(cspB64);
  assert.equal(sha256Hex(body), Buffer.from(cspB64!, "base64").toString("hex"));
});

test("offline recovery code hash: verification makes 0 outbound calls and 0 storage writes", () => {
  const g = globalThis as Record<string, unknown>;
  const saved = { fetch: g.fetch, WebSocket: g.WebSocket, XMLHttpRequest: g.XMLHttpRequest };
  const violations: string[] = [];
  g.fetch = () => {
    violations.push("fetch");
    throw new Error("unexpected fetch");
  };
  g.WebSocket = class {
    constructor() {
      violations.push("WebSocket");
      throw new Error("unexpected WebSocket");
    }
  };
  g.XMLHttpRequest = class {
    constructor() {
      violations.push("XMLHttpRequest");
      throw new Error("unexpected XMLHttpRequest");
    }
  };
  try {
    assert.equal(verifyOfflineRecovery().ok, true);
  } finally {
    g.fetch = saved.fetch;
    g.WebSocket = saved.WebSocket;
    g.XMLHttpRequest = saved.XMLHttpRequest;
  }
  assert.deepEqual(violations, []);
  const html = readFileSync(page, "utf8");
  const body: string = inlineScripts(html)[0].body;
  assert.ok(!/\bfetch\s*\(|XMLHttpRequest|WebSocket|localStorage|indexedDB|sendBeacon/.test(body.replace(/connect-src/g, "")));
  // The page itself never calls the network: it only builds calldata.
  assert.ok(!/fetch\(/.test(html));
  copyFileSync(page, join(scratch(), "offline-recovery.html"));
});
