import { describe, expect, it } from 'vitest';

import { isValidEncapsulationKey, kemDecapsulate, kemEncapsulate, kemKeygen, ML_KEM_1024, ML_KEM_768 } from '../../src/pq/kem.js';
import { acvp, b } from './vectors.js';

describe('ML-KEM-768 backend against NIST ACVP (FIPS 203) cases', () => {
  it.each(acvp.keygen)('keyGen tcId $tcId: (d, z) gives the NIST ek', (row) => {
    expect(kemKeygen(b(row.d + row.z), ML_KEM_768).ek).toEqual(b(row.ek));
  });

  it.each(acvp.encapsulation)('encapsulation tcId $tcId: Encaps_internal(ek, m) gives c and k', (row) => {
    const { ct, ssPq } = kemEncapsulate(b(row.ek), b(row.m), ML_KEM_768);

    expect(ct).toEqual(b(row.c));
    expect(ssPq).toEqual(b(row.k));
  });

  it.each(acvp.decapsulation)('decapsulation tcId $tcId ($reason): expanded dk gives k', (row) => {
    expect(kemDecapsulate(b(row.c), b(row.dk), ML_KEM_768)).toEqual(b(row.k));
  });

  it.each(acvp.encapsulation_key_check)('encapsulationKeyCheck tcId $tcId ($reason)', (row) => {
    expect(ML_KEM_768.isValidEncapsulationKey(b(row.ek))).toBe(row.testPassed);
  });

  it('refuses to encapsulate to a key that fails the check', () => {
    const bad = acvp.encapsulation_key_check.find((row) => !row.testPassed)!;

    expect(() => kemEncapsulate(b(bad.ek), undefined, ML_KEM_768)).toThrow(/encapsulation key check/);
  });

  it('rejects keys and ciphertexts of the wrong length (default ML-KEM-1024)', () => {
    expect(isValidEncapsulationKey(new Uint8Array(1567))).toBe(false);
    expect(() => kemDecapsulate(new Uint8Array(1567), new Uint8Array(3168))).toThrow(/1568 bytes/);
    expect(() => kemKeygen(new Uint8Array(63))).toThrow(/64 bytes/);
    expect(ML_KEM_1024.encapsulationKeyLength).toBe(1568);
  });
});
