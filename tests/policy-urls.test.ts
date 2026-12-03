import { describe, expect, expectTypeOf, it } from 'vitest';
import * as z from 'zod';

import { assertValidCatalog, parseCatalog } from '../src/index.js';
import type { PolicyUrls } from '../src/types.js';
import { aiCatalogSchema, policyUrlsSchema } from '../src/zod.js';

describe('policyUrlsSchema', () => {
  const privacyPolicyUrl = 'https://example.com/privacy';
  const termsOfServiceUrl = 'https://example.com/terms';

  it.each([
    {},
    { privacyPolicyUrl },
    { termsOfServiceUrl },
    { privacyPolicyUrl, termsOfServiceUrl },
  ])('accepts optional policy fields: %j', (value) => {
    expect(policyUrlsSchema.parse(value)).toEqual(value);
  });

  it.each(['privacyPolicyUrl', 'termsOfServiceUrl'] as const)(
    'rejects a malformed %s even when the other field is valid',
    (field) => {
      const value = { privacyPolicyUrl, termsOfServiceUrl, [field]: 42 };
      const result = policyUrlsSchema.safeParse(value);
      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error).toBeInstanceOf(z.ZodError);
        expect(result.error.issues).toEqual([
          expect.objectContaining({ code: 'invalid_type', path: [field] }),
        ]);
      }
      expect(() => policyUrlsSchema.parse(value)).toThrow(z.ZodError);
    },
  );

  it.each(['privacyPolicyUrl', 'termsOfServiceUrl'] as const)(
    'rejects explicit undefined or null for optional %s',
    (field) => {
      for (const value of [undefined, null]) {
        expect(policyUrlsSchema.safeParse({ [field]: value }).success).toBe(false);
      }
    },
  );

  it.each([undefined, null, false, 42, 'https://example.com/privacy', []])(
    'requires an object: %j',
    (value) => {
      expect(policyUrlsSchema.safeParse(value).success).toBe(false);
    },
  );

  it('preserves string values without URL format validation or normalization', () => {
    const value = { privacyPolicyUrl: '', termsOfServiceUrl: ' arbitrary text ' };
    expect(policyUrlsSchema.parse(value)).toEqual(value);
  });

  it('preserves unknown JSON-valued fields, including nested values', () => {
    const value = {
      privacyPolicyUrl,
      future: { values: [null, true, 42, 'text', { retained: [] }] },
    };
    expect(policyUrlsSchema.parse(value)).toEqual(value);
  });

  it.each([
    ['undefined', undefined],
    ['function', () => null],
    ['bigint', 1n],
    ['non-finite number', Number.NaN],
    ['nested undefined', { values: [undefined] }],
  ])('rejects an unknown non-JSON field: %s', (_name, future) => {
    expect(policyUrlsSchema.safeParse({ privacyPolicyUrl, future }).success).toBe(false);
  });

  it('exposes a closed authoring type as both schema input and output', () => {
    expectTypeOf<keyof PolicyUrls>().toEqualTypeOf<
      'privacyPolicyUrl' | 'termsOfServiceUrl'
    >();
    expectTypeOf<z.input<typeof policyUrlsSchema>>().toEqualTypeOf<PolicyUrls>();
    expectTypeOf<z.output<typeof policyUrlsSchema>>().toEqualTypeOf<PolicyUrls>();
  });

  it('leaves extension interpretation to consumers', () => {
    const value = {
      specVersion: '0.9',
      entries: [{
        identifier: 'example',
        type: 'custom',
        data: null,
        extensions: {
          'https://ai-catalog.org/extensions/policy-urls': {
            privacyPolicyUrl,
            termsOfServiceUrl: 42,
          },
        },
      }],
    };
    expect(parseCatalog(value)).toEqual(value);
    expect(aiCatalogSchema.parse(value)).toEqual(value);
    expect(() => assertValidCatalog(value)).not.toThrow();
  });
});
