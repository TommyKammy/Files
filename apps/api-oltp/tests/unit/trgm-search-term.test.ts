import { describe, expect, it } from 'vitest';
import { selectPrimaryTrigramTerm } from '../../src/repositories/authorization-repository.js';

describe('selectPrimaryTrigramTerm', () => {
  it('returns null when no trimmed term has at least 3 characters', () => {
    expect(selectPrimaryTrigramTerm([])).toBeNull();
    expect(selectPrimaryTrigramTerm(['', '  ', 'a', 'ab', '  xy  '])).toBeNull();
  });

  it('selects the longest trimmed term with deterministic first-seen tie-breaking', () => {
    expect(selectPrimaryTrigramTerm(['q4', '  roadmap  ', 'pdf'])).toBe('roadmap');
    expect(selectPrimaryTrigramTerm(['alpha', 'bravo', 'hi'])).toBe('alpha');
    expect(selectPrimaryTrigramTerm(['議事録', '予算'])).toBe('議事録');
  });
});
