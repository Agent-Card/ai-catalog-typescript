import { describe, expect, it } from 'vitest';

import {
  endorsesExtension,
  type ExtensionCheckResult,
  type TrustManifestEvaluation,
} from '../src/index.js';

const key = 'https://ai-catalog.org/extensions/policy-urls';

function passing(
  check: ExtensionCheckResult | undefined,
  isPublisherEndorsement = true,
): Extract<TrustManifestEvaluation, { status: 'passed' }> {
  return {
    status: 'passed',
    manifest: { contributor: 'did:web:example.com' },
    isPublisherEndorsement,
    extensionChecks: check === undefined ? {} : { [key]: check },
  };
}

describe('endorsesExtension', () => {
  it.each([
    { status: 'mismatch' },
    { status: 'invalid_digest' },
    { status: 'algorithm_not_implemented', algorithm: 'blake3' },
    { status: 'not_in_entry' },
    { status: 'invalid_value', error: new TypeError('Invalid JSON value') },
    undefined,
  ] as const)('requires a matching extension digest: %j', (check) => {
    expect(endorsesExtension(key)(passing(check))).toBe(false);
  });

  it.each(['unsigned', 'not_checked', 'expired', 'not_yet_valid'] as const)(
    'does not select a %s contribution',
    (status) => {
      expect(endorsesExtension(key)({
        status,
        manifest: { contributor: 'did:web:example.com' },
      })).toBe(false);
    },
  );

  it('selects publisher and assessor matches in order and preserves result references', () => {
    const publisher = passing({ status: 'match' });
    const assessor = passing({ status: 'match' }, false);
    const results = [passing({ status: 'mismatch' }), assessor, publisher, assessor];

    const selected = results.filter(endorsesExtension(key));
    expect(selected).toEqual([assessor, publisher, assessor]);
    expect(selected[0]).toBe(assessor);
    expect(selected[1]).toBe(publisher);
    expect(results.find(endorsesExtension(key))).toBe(assessor);
    expect(results.some(endorsesExtension(key))).toBe(true);
  });

  it('compares exact extension keys without normalization', () => {
    const result = passing({ status: 'match' });
    expect(endorsesExtension(key)(result)).toBe(true);
    expect(endorsesExtension(key.toUpperCase())(result)).toBe(false);
    expect(endorsesExtension(`${key}/`)(result)).toBe(false);
  });
});
