import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';

import { adapter as hybrid } from './hybrid-adapter.js';
import { adapter as plain } from './kohaku-adapter.js';

/**
 * Runs the erc8441-ts conformance suite (19 cases, github.com/siriusthemaster/erc8441-ts, conformance/) against this
 * package. The suite is not vendored: set ERC8441_TS_DIR, or check erc8441-ts out next to this repo. Without it the
 * tests are skipped and say so.
 */
const dir = resolve(process.env.ERC8441_TS_DIR ?? '../erc8441-ts');
const have = existsSync(resolve(dir, 'conformance/cases.ts'));

describe.skipIf(!have)('ERC-8441 conformance suite (erc8441-ts), 19 cases', () => {
  for (const adapter of [plain, hybrid]) {
    it(`${adapter.name}: 19/19`, async () => {
      const { CASES, runCases } = (await import(pathToFileURL(resolve(dir, 'conformance/cases.ts')).href)) as {
        CASES: unknown[];
        runCases(a: unknown): Promise<{ id: string; pass: boolean; detail?: string }[]>;
      };
      const results = await runCases(adapter);
      const failed = results.filter((r) => !r.pass);

      expect(failed.map((r) => `${r.id}: ${r.detail}`)).toEqual([]);
      expect(results.length).toBe(CASES.length);
      expect(CASES.length).toBe(19);
    }, 120_000);
  }
});

describe.runIf(!have)('ERC-8441 conformance suite (erc8441-ts)', () => {
  it('is skipped: erc8441-ts is not checked out (set ERC8441_TS_DIR)', () => {
    expect(have).toBe(false);
  });
});
