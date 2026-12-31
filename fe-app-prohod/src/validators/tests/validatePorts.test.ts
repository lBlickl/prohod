import { describe, expect, it } from 'vitest';
import { normalizePorts, validatePorts } from '../validatePorts';

describe('validatePorts and normalizePorts', () => {
  it('accepts single ports and ranges and normalizes them', () => {
    expect(validatePorts('443').valid).toBe(true);
    expect(validatePorts('8000-9000').valid).toBe(true);
    expect(validatePorts('1').valid).toBe(true);
    expect(validatePorts('65535').valid).toBe(true);
    expect(validatePorts('1-65535').valid).toBe(true);
    expect(normalizePorts('443')).toEqual(['443']);
    expect(normalizePorts('8000-8000')).toEqual(['8000']);
  });

  it('accepts whitespace- and comma-separated text and arrays', () => {
    expect(normalizePorts('443, 8443 8080')).toEqual(['443', '8080', '8443']);
    expect(normalizePorts(['443', '8000-9000', '9000-9010'])).toEqual([
      '443',
      '8000-9010',
    ]);
    expect(normalizePorts([443, '8443-8445'])).toEqual(['443', '8443-8445']);
  });

  it('merges overlapping and adjacent ranges deterministically', () => {
    expect(
      normalizePorts(['9000-9010', '443', '8000-9005', '445-450']),
    ).toEqual(['443', '445-450', '8000-9010']);
    expect(normalizePorts(['80-90', '90-100'])).toEqual(['80-100']);
    expect(normalizePorts(['65534', '65535'])).toEqual(['65534-65535']);
  });

  it('allows an empty value or list', () => {
    for (const value of [undefined, null, '', '   ', [], [''], [' , ']]) {
      expect(validatePorts(value).valid).toBe(true);
      expect(normalizePorts(value)).toEqual([]);
    }
  });

  it('refuses out-of-range, zero, reversed and malformed ports', () => {
    const bad = [
      '0',
      '0-443',
      '65536',
      '443-65536',
      '9000-8000',
      'abc',
      '-5',
      '80-',
      '1-2-3',
      '443.5',
      '0x1bb',
      '443:9000',
    ];
    for (const item of bad) {
      const result = validatePorts(item);
      expect(result.valid, item).toBe(false);
      expect(result.message, item).toBeTruthy();
    }
  });
});
