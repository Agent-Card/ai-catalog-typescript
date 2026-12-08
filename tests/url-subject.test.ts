import { Buffer } from 'node:buffer';
import Ajv2020 from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';
import {
  assertValidCatalog,
  CatalogValidationError,
  safeParseCatalog,
} from '../src/index.js';
import { aiCatalogSchema } from '../src/zod.js';
import rawSchema from '../schema/ai-catalog.schema.json';

const digest = `sha256:${'a'.repeat(64)}`;
const url = 'https://example.com/artifact.json';
const fields = { identifier: 'urn:example:artifact', type: 'application/json' };
const header = Buffer.from(JSON.stringify({
  alg: 'ES256', typ: 'ai-catalog-trust-manifest+jws',
})).toString('base64url');
const signature = {
  signer: 'did:example:publisher',
  profile: 'https://example.com/custom-profile',
  issuedAt: '2026-01-01T00:00:00Z',
  jws: `${header}..${Buffer.alloc(64).toString('base64url')}`,
};

function catalog(subject: Record<string, unknown>, entry: Record<string, unknown> = { url }) {
  return {
    specVersion: '0.9',
    entries: [{
      ...fields, ...entry,
      trustManifests: [{ contributor: signature.signer, subject: { ...fields, ...subject }, signature }],
    }],
  };
}

const validateJsonSchema = new Ajv2020({ strict: false, validateFormats: false }).compile(rawSchema);

describe('URL-bound subjects across parsing, schemas and authoring validation', () => {
  it.each([
    [{ url }, { url }],
    [{ digest }, { url, digest }],
    [{ digest, url }, { url, digest }],
    [{ digest }, { data: null, digest }],
  ])('accepts the supported subject bindings %j', (subject, entry) => {
    const value = catalog(subject, entry);
    expect(safeParseCatalog(value).success).toBe(true);
    expect(aiCatalogSchema.safeParse(value).success).toBe(true);
    expect(validateJsonSchema(value)).toBe(true);
    expect(() => assertValidCatalog(value)).not.toThrow();
  });

  it.each([{}, { digest: undefined }, { url: undefined }, { digest: undefined, url }])(
    'rejects a missing binding or explicit undefined: %j', (subject) => {
      const value = catalog(subject);
      expect(safeParseCatalog(value).success).toBe(false);
      expect(aiCatalogSchema.safeParse(value).success).toBe(false);
    },
  );

  it('requires at least one binding in the generated schema', () => {
    expect(validateJsonSchema(catalog({}))).toBe(false);
  });

  it.each([
    'https://example.com/a?x=1#part',
    'HTTPS://EXAMPLE.com:443/A%2fb',
    'https://[2001:db8::1]/a',
  ])('preserves an absolute HTTPS URL exactly: %s', (subjectUrl) => {
    const value = catalog({ url: subjectUrl, futureField: { retained: true } }, { url: subjectUrl });
    expect(safeParseCatalog(value)).toMatchObject({ success: true, data: value });
    expect(aiCatalogSchema.parse(value)).toEqual(value);
    expect(validateJsonSchema(value)).toBe(true);
    expect(() => assertValidCatalog(value)).not.toThrow();
  });

  it.each([
    '/artifact', 'http://example.com/artifact', 'https:example.com',
    'https:///example.com', 'https://', 'https://?x=1',
    'https://example.com/a\n', 'https://example.com/a b', 'https://example.com\\artifact',
  ])('defers URL syntax from ingestion and rejects it when authoring: %j', (subjectUrl) => {
    const value = catalog({ url: subjectUrl }, { url: subjectUrl });
    expect(safeParseCatalog(value).success).toBe(true);
    expect(aiCatalogSchema.safeParse(value).success).toBe(false);
    expect(validateJsonSchema(value)).toBe(false);
    expect(() => assertValidCatalog(value)).toThrow(CatalogValidationError);
  });

  it.each([
    [{ url }, { url, digest }, 'digest'],
    [{ digest, url }, { url }, 'digest'],
    [{ digest, url }, { url, digest: `sha256:${'b'.repeat(64)}` }, 'digest'],
    [{ url }, { url: 'https://example.com/other' }, 'url'],
    [{ digest, url }, { data: null, digest }, 'url'],
  ])('checks subject/entry correspondence during authoring only: %j', (subject, entry, field) => {
    const value = catalog(subject, entry);
    expect(safeParseCatalog(value).success).toBe(true);
    expect(aiCatalogSchema.safeParse(value).success).toBe(true);
    expect(validateJsonSchema(value)).toBe(true);
    expect(() => assertValidCatalog(value)).toThrow(CatalogValidationError);
    try { assertValidCatalog(value); } catch (error) {
      expect((error as CatalogValidationError).issues).toContainEqual(expect.objectContaining({
        path: ['entries', 0, 'trustManifests', 0, 'subject', field],
        code: 'inconsistent_value',
      }));
    }
  });
});
