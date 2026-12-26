#!/usr/bin/env node
/**
 * verify-offline-recovery.mjs: SHA-256 code-hash check for the single-file offline
 * IPFS-pinnable recovery page (recovery/offline-recovery.html), modeled on
 * z0r0z/tacit c592c66 (published SHA-256 + CSP that names the one allowed script by hash).
 *
 * Checks, all offline (reads local files only, makes no network request):
 *  1. SHA-256 of the exact file bytes equals the pin in recovery/offline-recovery.sha256.
 *  2. The page has exactly one <script>, it is inline, and there is no external
 *     script/link/img/iframe/object/embed source.
 *  3. The Content-Security-Policy script-src names exactly that script by its SHA-256
 *     (base64) and does not allow 'unsafe-inline' or 'unsafe-eval' for scripts.
 *  4. Every URL the page can connect to is on the strict host allowlist in the page.
 *
 * Usage:
 *   node scripts/verify-offline-recovery.mjs           # verify (exit 1 on mismatch)
 *   node scripts/verify-offline-recovery.mjs --write   # after editing the page: recompute the
 *                                                      # CSP script hash and rewrite the pin
 *   node scripts/verify-offline-recovery.mjs --file path/to/copy.html   # check a downloaded copy
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, basename } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
export const PAGE = 'recovery/offline-recovery.html';
export const PIN = 'recovery/offline-recovery.sha256';

const sha256 = (buf) => createHash('sha256').update(buf).digest();

export function inlineScripts(html) {
  const out = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let m;
  while ((m = re.exec(html))) out.push({ attrs: m[1] ?? '', body: m[2] ?? '' });
  return out;
}

export function cspOf(html) {
  const m = /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"/i.exec(html);
  return m ? m[1] : null;
}

function scriptSrc(csp) {
  for (const d of csp.split(';')) {
    const parts = d.trim().split(/\s+/);
    if (parts[0] === 'script-src') return parts.slice(1);
  }
  return null;
}

/** Recompute the CSP script hash for the page's single inline script. */
export function withUpdatedCspHash(html) {
  const scripts = inlineScripts(html);
  if (scripts.length !== 1) throw new Error(`expected exactly one inline script, found ${scripts.length}`);
  const b64 = sha256(Buffer.from(scripts[0].body, 'utf8')).toString('base64');
  const csp = cspOf(html);
  if (csp === null) throw new Error('missing Content-Security-Policy meta');
  const dirs = csp.split(';').map((d) => d.trim()).filter(Boolean);
  let seen = false;
  const next = dirs.map((d) => {
    if (d.split(/\s+/)[0] === 'script-src') {
      seen = true;
      return `script-src 'sha256-${b64}'`;
    }
    return d;
  });
  if (!seen) next.push(`script-src 'sha256-${b64}'`);
  return html.replace(csp, next.join('; ') + ';');
}

export function verifyOfflineRecovery({ rootDir = root, file, pinFile } = {}) {
  const pagePath = file ?? join(rootDir, PAGE);
  const pinPath = pinFile ?? join(rootDir, PIN);
  const bytes = readFileSync(pagePath);
  const html = bytes.toString('utf8');
  const results = [];
  const check = (name, ok, detail) => results.push({ name, ok, detail });

  const actual = sha256(bytes).toString('hex');
  let pinned = null;
  try {
    const line = readFileSync(pinPath, 'utf8').split('\n').map((l) => l.trim()).find((l) => l && !l.startsWith('#'));
    const m = line ? /^([0-9a-f]{64})\s+\*?(\S+)$/.exec(line) : null;
    if (m && m[2] === basename(PAGE)) pinned = m[1];
  } catch {
    pinned = null;
  }
  check('file-sha256', pinned !== null && pinned === actual, `actual=${actual} pinned=${pinned ?? 'missing'}`);

  const scripts = inlineScripts(html);
  const externalScript = scripts.some((s) => /\bsrc\s*=/i.test(s.attrs));
  check('single-inline-script', scripts.length === 1 && !externalScript, `${scripts.length} script element(s), external=${externalScript}`);

  const externalRes = /<(?:link|img|iframe|object|embed|source|audio|video)\b[^>]*\b(?:src|href|data)\s*=\s*["']?\s*(?:https?:)?\/\//i.test(html)
    || /@import\b/i.test(html);
  check('no-external-resources', !externalRes, externalRes ? 'external resource reference found' : 'none');

  const csp = cspOf(html);
  if (csp === null || scripts.length !== 1) {
    check('csp-script-hash', false, csp === null ? 'missing CSP' : 'script count != 1');
  } else {
    const src = scriptSrc(csp) ?? [];
    const want = `'sha256-${sha256(Buffer.from(scripts[0].body, 'utf8')).toString('base64')}'`;
    const unsafe = src.some((s) => /^'unsafe-(inline|eval)'$/i.test(s) || s === '*' || /^https?:/i.test(s));
    const ok = src.length === 1 && src[0] === want && !unsafe;
    check('csp-script-hash', ok, `script-src ${src.join(' ') || '(missing)'}; expected ${want}`);
  }

  const allow = /ALLOWED_HOSTS\s*=\s*new Set\(\[([^\]]*)\]\)/.exec(html);
  const hosts = allow ? [...allow[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]) : [];
  const connect = csp ? (csp.split(';').map((d) => d.trim()).find((d) => d.startsWith('connect-src')) ?? '') : '';
  const connectHosts = connect.split(/\s+/).slice(1).map((u) => {
    try { return new URL(u.replace(':*', '')).hostname; } catch { return u; }
  });
  const badConnect = connectHosts.filter((h) => !hosts.includes(h));
  check('connect-src-allowlist', hosts.length > 0 && connectHosts.length > 0 && badConnect.length === 0,
    badConnect.length ? `not allowlisted: ${badConnect.join(', ')}` : `${connectHosts.length} host(s) allowlisted`);

  return { ok: results.every((r) => r.ok), results, sha256: actual, pinned };
}

function main() {
  const args = process.argv.slice(2);
  const fileIdx = args.indexOf('--file');
  const file = fileIdx >= 0 ? args[fileIdx + 1] : undefined;
  if (args.includes('--write')) {
    const pagePath = join(root, PAGE);
    const html = withUpdatedCspHash(readFileSync(pagePath, 'utf8'));
    writeFileSync(pagePath, html);
    const hex = sha256(readFileSync(pagePath)).toString('hex');
    writeFileSync(join(root, PIN), `${hex}  ${basename(PAGE)}\n`);
    console.log(`wrote CSP script hash and ${PIN}: ${hex}`);
  }
  const v = verifyOfflineRecovery(file ? { file } : {});
  for (const r of v.results) console.log(`${r.ok ? 'ok  ' : 'FAIL'} ${r.name}: ${r.detail}`);
  console.log(`sha256 ${v.sha256}  ${basename(file ?? PAGE)}`);
  console.log(`content-addressed copy name: offline-recovery-${v.sha256.slice(0, 12)}.html`);
  if (!v.ok) {
    console.error('verify-offline-recovery: FAIL');
    process.exit(1);
  }
  console.log('verify-offline-recovery: OK');
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
