import { describe, expect, it } from 'vitest';
import { selectPrimaryTrigramTerm } from '../../src/repositories/authorization-repository.js';

describe('selectPrimaryTrigramTerm', () => {
  it('returns null when no trimmed term has at least 3 Unicode code points', () => {
    expect(selectPrimaryTrigramTerm([])).toBeNull();
    expect(selectPrimaryTrigramTerm(['', '  ', 'a', 'ab', '  xy  '])).toBeNull();
    // Supplementary plane characters (surrogate pairs) count as 1 code point in PG char_length.
    expect(selectPrimaryTrigramTerm(['📁a', '🚀b', '😀'])).toBeNull();
  });

  it('selects the longest trimmed term by code point count with deterministic first-seen tie-breaking', () => {
    expect(selectPrimaryTrigramTerm(['q4', '  roadmap  ', 'pdf'])).toBe('roadmap');
    expect(selectPrimaryTrigramTerm(['alpha', 'bravo', 'hi'])).toBe('alpha');
    expect(selectPrimaryTrigramTerm(['議事録', '予算'])).toBe('議事録');
    // '📁a' is 2 code points (ignored), 'abc' is 3 code points (selected), '📁ab' is 3 code points.
    expect(selectPrimaryTrigramTerm(['📁a', 'abc'])).toBe('abc');
    expect(selectPrimaryTrigramTerm(['📁ab', 'xy'])).toBe('📁ab');
  });
});
