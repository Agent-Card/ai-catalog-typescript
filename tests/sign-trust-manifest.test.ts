import { Buffer } from 'node:buffer';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { CompactSign, FlattenedSign } from 'jose';
import { describe, expect, it, vi } from 'vitest';

import type { CatalogEntry, JsonValue } from '../src/index.js';
import {
  signTrustManifest,
  type JwsSigningResult,
  type TrustManifestSigner,
  type TrustManifestSignatureMetadata,
} from '../src/internal/signing.js';
import {
  checkTrustManifestSignature,
  createTrustManifestSignaturePayload,
} from '../src/verification.js';

const keys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const body = () => ({
  contributor: 'did:web:auditor.example',
  subject: {
    identifier: 'urn:air:publisher.example:agent:example',
    type: 'application/json',
    digest: `sha256:${'0'.repeat(64)}`,
  },
});
const metadata = () => ({
  profile: 'did-web-v1',
  issuedAt: '2026-10-30T00:00:00Z',
});

const jsonDigest = (canonicalJson: string) =>
  `sha256:${createHash('sha256').update(canonicalJson).digest('hex')}`;

function nodeJws(payload: Uint8Array, header: Record<string, JsonValue>): string {
  const protectedSegment = Buffer.from(JSON.stringify(header)).toString('base64url');
  const payloadSegment = Buffer.from(payload).toString('base64url');
  const signatureSegment = sign('sha256', Buffer.from(`${protectedSegment}.${payloadSegment}`), {
    key: keys.privateKey,
    dsaEncoding: 'ieee-p1363',
  }).toString('base64url');
  return `${protectedSegment}.${payloadSegment}.${signatureSegment}`;
}

const compactSigner: TrustManifestSigner = ({ payload, typ }) =>
  new CompactSign(payload).setProtectedHeader({ alg: 'ES256', typ }).sign(keys.privateKey);

describe('signTrustManifest', () => {
  it.each(['compact', 'detached', 'flattened'] as const)('accepts native %s JWS and returns a verifiable detached manifest', async (format) => {
    const result = await signTrustManifest(body(), async ({ payload, typ }) => {
      if (format === 'flattened') {
        return new FlattenedSign(payload).setProtectedHeader({ alg: 'ES256', typ }).sign(keys.privateKey);
      }
      const compact = await new CompactSign(payload).setProtectedHeader({ alg: 'ES256', typ }).sign(keys.privateKey);
      return format === 'compact' ? compact : compact.replace(/\.[^.]+\./, '..');
    }, metadata());
    expect(result.signature.signer).toBe(body().contributor);
    expect(result.signature.jws.split('.')[1]).toBe('');
    expect(await checkTrustManifestSignature(result, {
      publicKey: keys.publicKey.toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']),
      expectedAlgorithm: 'ES256',
    })).toEqual({ status: 'valid' });
  });

  it('defaults signature fields before asynchronous signing in both forms', async () => {
    vi.useFakeTimers();
    try {
      const issuedAt = '2026-10-31T00:00:00.000Z';
      vi.setSystemTime(new Date(issuedAt));
      const result = await signTrustManifest(body(), async ({ payload, typ }) => {
        const signedPayload = JSON.parse(new TextDecoder().decode(payload));
        expect(signedPayload.signature).toEqual({
          signer: body().contributor,
          profile: 'did-web-v1',
          issuedAt,
        });
        vi.setSystemTime(new Date('2026-11-01T00:00:00.000Z'));
        return compactSigner({ payload, typ });
      });
      expect(result.signature.issuedAt).toBe(issuedAt);
      expect(result.signature.profile).toBe('did-web-v1');
      expect(Object.hasOwn(result.signature, 'expiresAt')).toBe(false);
      expect(await checkTrustManifestSignature(result, {
        publicKey: keys.publicKey.toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']),
        expectedAlgorithm: 'ES256',
      })).toEqual({ status: 'valid' });

      vi.setSystemTime(new Date(issuedAt));
      const entry = { ...body().subject, data: null };
      const fromEntry = await signTrustManifest({
        contributor: body().contributor,
        subjectSource: { entry },
      }, compactSigner);
      expect(fromEntry.signature.profile).toBe('did-web-v1');
      expect(fromEntry.signature.issuedAt).toBe(issuedAt);
      expect(fromEntry.subject).toEqual(body().subject);
    } finally {
      vi.useRealTimers();
    }
  });

  it('applies independent overrides without mutating signature metadata', async () => {
    vi.useFakeTimers();
    try {
      const now = '2026-10-31T00:00:00.000Z';
      vi.setSystemTime(new Date(now));
      const customProfile = { profile: 'custom' };
      const customTime = { issuedAt: '2026-10-30T01:02:03+00:00' };
      const expiryOnly = { expiresAt: '2027-01-01T00:00:00Z' };
      const profileResult = await signTrustManifest(body(), compactSigner, customProfile);
      expect(profileResult.signature.profile).toBe('custom');
      expect(profileResult.signature.issuedAt).toBe(now);
      const timeResult = await signTrustManifest(body(), compactSigner, customTime);
      expect(timeResult.signature.profile).toBe('did-web-v1');
      expect(timeResult.signature.issuedAt).toBe(customTime.issuedAt);
      const expiryResult = await signTrustManifest(body(), compactSigner, expiryOnly);
      expect(expiryResult.signature.expiresAt).toBe(expiryOnly.expiresAt);
      expect(expiryResult.signature.issuedAt).toBe(now);
      expect(customProfile).toEqual({ profile: 'custom' });
      expect(customTime).toEqual({ issuedAt: '2026-10-30T01:02:03+00:00' });
      expect(expiryOnly).toEqual({ expiresAt: '2027-01-01T00:00:00Z' });
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    { profile: undefined },
    { issuedAt: undefined },
    { profile: null },
    { issuedAt: null },
  ])('does not replace explicitly invalid signature metadata with defaults: %j', async (invalidMetadata) => {
    const signer = vi.fn(compactSigner);
    await expect(signTrustManifest(body(), signer, invalidMetadata as unknown as TrustManifestSignatureMetadata)).rejects.toThrow(TypeError);
    expect(signer).not.toHaveBeenCalled();
  });

  it('supports synchronous signing callbacks', async () => {
    const result = await signTrustManifest(body(), ({ payload, typ }) =>
      nodeJws(payload, { alg: 'ES256', typ }), metadata());
    expect(result.signature.jws).toContain('..');
  });

  it('derives only the defined subject fields and preserves an empty version', async () => {
    const manifest = body();
    const entry = {
      ...manifest.subject,
      version: '',
      url: 'https://mirror.example/artifact',
      extensions: { 'example.com': { hidden: true } },
    };
    const before = structuredClone(entry);
    const signed = await signTrustManifest({
      contributor: manifest.contributor,
      subjectSource: { entry },
    }, compactSigner, metadata());
    expect(signed.subject).toEqual({ ...manifest.subject, version: '' });
    expect(entry).toEqual(before);
    expect(signed.contributor).toBe('did:web:auditor.example');
  });

  it.each([undefined, 'when-required', 'when-available'] as const)(
    'derives URL entry bindings with includeUrl=%s and preserves the exact URL',
    async (includeUrl) => {
      const url = 'https://EXAMPLE.com:443/a/../artifact%2f?q=%7E#part';
      for (const withDigest of [false, true]) {
        const entry = {
          identifier: body().subject.identifier,
          type: body().subject.type,
          version: '',
          url,
          ...(withDigest ? { digest: body().subject.digest } : {}),
        };
        for (const field of ['data', 'extensions', 'trustManifests', 'unrelated']) {
          Object.defineProperty(entry, field, {
            enumerable: true,
            get() { throw new Error(`must not read ${field}`); },
          });
        }
        const signed = await signTrustManifest({
          contributor: body().contributor,
          subjectSource: { entry, ...(includeUrl === undefined ? {} : { includeUrl }) },
        }, compactSigner, metadata());
        expect(signed.subject).toEqual({
          identifier: entry.identifier,
          type: entry.type,
          version: '',
          ...(withDigest ? { digest: body().subject.digest } : {}),
          ...(!withDigest || includeUrl === 'when-available' ? { url } : {}),
        });
        const payload = JSON.parse(new TextDecoder().decode(createTrustManifestSignaturePayload(signed)));
        expect(payload.subject).toEqual(signed.subject);
        expect(Object.hasOwn(signed, 'subjectSource')).toBe(false);
        expect(Object.hasOwn(payload, 'subjectSource')).toBe(false);
        expect(Object.hasOwn(signed.subject, 'extensionDigests')).toBe(false);
        expect(await checkTrustManifestSignature(signed, {
          publicKey: keys.publicKey.toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']),
          expectedAlgorithm: 'ES256',
        })).toEqual({ status: 'valid' });
      }
    },
  );

  it.each([undefined, 'when-required'] as const)('does not inspect an unused URL with includeUrl=%s', async (includeUrl) => {
    const entry = { ...body().subject, data: null };
    const urlGetter = vi.fn(() => { throw new Error('must not invoke an unused URL accessor'); });
    Object.defineProperty(entry, 'url', { enumerable: true, get: urlGetter });
    const signed = await signTrustManifest({
      contributor: body().contributor,
      subjectSource: { entry, ...(includeUrl === undefined ? {} : { includeUrl }) },
    }, compactSigner, metadata());
    expect(signed.subject).toEqual(body().subject);
    expect(urlGetter).not.toHaveBeenCalled();
  });

  it.each([undefined, 'when-required', 'when-available'] as const)('derives only a digest for inline data with includeUrl=%s', async (includeUrl) => {
    const entry = { ...body().subject, data: null };
    Object.defineProperty(entry, 'data', {
      get() { throw new Error('must not inspect or hash inline artifact data'); },
    });
    const signed = await signTrustManifest({
      contributor: body().contributor,
      subjectSource: { entry, ...(includeUrl === undefined ? {} : { includeUrl }) },
    }, compactSigner, metadata());
    expect(signed.subject).toEqual(body().subject);
  });

  it.each([undefined, null, '', 'always', 'never', false, [], {}])('rejects an explicitly invalid includeUrl=%j before signing', async (includeUrl) => {
    const signer = vi.fn(compactSigner);
    await expect(signTrustManifest({
      contributor: body().contributor,
      subjectSource: { entry: { ...body().subject, data: null }, includeUrl },
    } as never, signer, metadata())).rejects.toThrow(TypeError);
    expect(signer).not.toHaveBeenCalled();
  });

  it.each(['includeUrl', 'url', 'digest'] as const)('rejects consumed %s accessors and non-enumerable members without invoking them', async (field) => {
    const signer = vi.fn(compactSigner);
    const getter = vi.fn(() => { throw new Error('must not invoke a consumed accessor'); });
    for (const descriptor of [
      { enumerable: true, get: getter },
      { enumerable: false, value: field === 'includeUrl' ? 'when-available' : 'https://example.com/artifact' },
    ]) {
      const subjectSource = {
        entry: { ...body().subject, url: 'https://example.com/artifact' },
        includeUrl: 'when-available',
      };
      Object.defineProperty(field === 'includeUrl' ? subjectSource : subjectSource.entry, field, descriptor);
      await expect(signTrustManifest({
        contributor: body().contributor,
        subjectSource,
      } as never, signer, metadata())).rejects.toThrow(TypeError);
    }
    expect(getter).not.toHaveBeenCalled();
    expect(signer).not.toHaveBeenCalled();
  });

  it.each([
    '', '/artifact', '//example.com/artifact', 'http://example.com/artifact',
    'https:artifact', 'https:///artifact', 'https://', 'https://example.com/a b',
    'https://example.com/%GG', 'https://example.com/\\artifact',
    undefined, null, 42,
  ])('rejects invalid included URL %j without falling back to the digest', async (url) => {
    const signer = vi.fn(compactSigner);
    for (const withDigest of [false, true]) {
      for (const includeUrl of [undefined, 'when-required', 'when-available'] as const) {
        if (withDigest && includeUrl !== 'when-available') continue;
        await expect(signTrustManifest({
          contributor: body().contributor,
          subjectSource: {
            entry: {
              identifier: body().subject.identifier,
              type: body().subject.type,
              url,
              ...(withDigest ? { digest: body().subject.digest } : {}),
            },
            ...(includeUrl === undefined ? {} : { includeUrl }),
          },
        } as never, signer, metadata())).rejects.toThrow(TypeError);
      }
    }
    expect(signer).not.toHaveBeenCalled();
  });

  it.each([undefined, null, '', 'invalid'])('does not drop an invalid present digest %j in favor of a URL', async (digest) => {
    const signer = vi.fn(compactSigner);
    await expect(signTrustManifest({
      contributor: body().contributor,
      subjectSource: {
        entry: { identifier: 'artifact', type: 'application/json', url: 'https://example.com/artifact', digest },
        includeUrl: 'when-available',
      },
    } as never, signer, metadata())).rejects.toThrow(TypeError);
    expect(signer).not.toHaveBeenCalled();
  });

  it.each([
    ['omitted', undefined],
    ['empty', []],
  ] as const)('does not traverse artifact data or extensions with %s extension selection', async (_, extensionKeys) => {
    const entry = { ...body().subject, data: null };
    for (const field of ['data', 'extensions', 'trustManifests', 'unrelated']) {
      Object.defineProperty(entry, field, {
        enumerable: true,
        get() { throw new Error(`must not read ${field}`); },
      });
    }
    const signed = await signTrustManifest({
      contributor: body().contributor,
      subjectSource: extensionKeys === undefined ? { entry } : { entry, extensionKeys },
    }, compactSigner, metadata());
    expect(signed.subject).toEqual(body().subject);
    expect(Object.hasOwn(signed.subject, 'extensionDigests')).toBe(false);
  });

  it.each([undefined, 'when-required', 'when-available'] as const)('requires a declared inline digest before signing with includeUrl=%s', async (includeUrl) => {
    const signer = vi.fn(compactSigner);
    await expect(signTrustManifest({
      contributor: body().contributor,
      subjectSource: {
        entry: { identifier: 'x', type: 'application/json', data: {} },
        ...(includeUrl === undefined ? {} : { includeUrl }),
      },
    }, signer, metadata())).rejects.toThrow(TypeError);
    expect(signer).not.toHaveBeenCalled();
  });

  it('hashes only selected whole JSON extension values with SHA-256', async () => {
    const policyKey = 'https://ai-catalog.org/extensions/policy-urls';
    const extensions = {
      [policyKey]: {
        termsOfServiceUrl: 'https://example.com/terms',
        privacyPolicyUrl: 'https://example.com/privacy',
        unknown: { z: [true, 3, null], a: 'covered' },
      },
      'example.com/list': [2, { b: false, a: 1 }],
      'example.com/text': '{"a":1}',
      'example.com/null': null,
    };
    Object.defineProperty(extensions, 'example.com/unselected', {
      enumerable: true,
      get() { throw new Error('must not read an unselected extension'); },
    });
    const entry = { ...body().subject, data: null, extensions };
    Object.defineProperty(entry, 'data', {
      get() { throw new Error('must not hash the artifact'); },
    });
    const manifest = {
      contributor: body().contributor,
      subjectSource: {
        entry,
        extensionKeys: [policyKey, 'example.com/list', 'example.com/text', 'example.com/null', policyKey],
      },
      unknown: { subjectSource: { retained: true } },
      extensions: { 'example.com': { subjectSource: 'also covered' } },
    };
    let callbackPayload: Record<string, unknown> | undefined;
    const signed = await signTrustManifest(manifest, ({ payload, typ }) => {
      callbackPayload = JSON.parse(new TextDecoder().decode(payload));
      return compactSigner({ payload, typ });
    }, metadata());
    const expectedDigests = {
      [policyKey]: jsonDigest('{"privacyPolicyUrl":"https://example.com/privacy","termsOfServiceUrl":"https://example.com/terms","unknown":{"a":"covered","z":[true,3,null]}}'),
      'example.com/list': jsonDigest('[2,{"a":1,"b":false}]'),
      'example.com/text': jsonDigest('"{\\"a\\":1}"'),
      'example.com/null': jsonDigest('null'),
    };
    expect(signed.subject).toEqual({ ...body().subject, extensionDigests: expectedDigests });
    expect(callbackPayload?.subject).toEqual(signed.subject);
    expect(Object.hasOwn(signed, 'subjectSource')).toBe(false);
    expect(Object.hasOwn(callbackPayload ?? {}, 'subjectSource')).toBe(false);
    expect(callbackPayload?.unknown).toEqual(manifest.unknown);
    expect(callbackPayload?.extensions).toEqual(manifest.extensions);
    expect((signed as unknown as { unknown: unknown }).unknown).toEqual(manifest.unknown);
    expect(signed.extensions).toEqual(manifest.extensions);
  });

  it('preserves exact own extension keys including __proto__ in the subject and payload', async () => {
    const extensions = JSON.parse('{"__proto__":{"value":1},"constructor":null,"https://EXAMPLE.com/policy":{"a":1}}') as Record<string, JsonValue>;
    const expectedDigests = Object.fromEntries([
      ['__proto__', jsonDigest('{"value":1}')],
      ['constructor', jsonDigest('null')],
      ['https://EXAMPLE.com/policy', jsonDigest('{"a":1}')],
    ]);
    const signed = await signTrustManifest({
      contributor: body().contributor,
      subjectSource: {
        entry: { ...body().subject, data: null, extensions },
        extensionKeys: Object.keys(extensions),
      },
    }, compactSigner, metadata());
    expect(signed.subject.extensionDigests).toEqual(expectedDigests);
    expect(Object.hasOwn(signed.subject.extensionDigests ?? {}, '__proto__')).toBe(true);
    const payload = JSON.parse(new TextDecoder().decode(createTrustManifestSignaturePayload(signed)));
    expect(payload.subject.extensionDigests).toEqual(expectedDigests);
  });

  it.each([
    ['absent extensions', undefined, ['example.com/missing']],
    ['absent key after a present key', { 'example.com/present': null }, ['example.com/present', 'example.com/missing']],
    ['inherited key', {}, ['__proto__']],
    ['differently cased key', { 'https://EXAMPLE.com/policy': null }, ['https://example.com/policy']],
  ] as const)('rejects a selected missing extension before calling the signer: %s', async (_, extensions, extensionKeys) => {
    const signer = vi.fn(compactSigner);
    const entry = {
      ...body().subject,
      data: null,
      ...(extensions === undefined ? {} : { extensions }),
    };
    await expect(signTrustManifest({
      contributor: body().contributor,
      subjectSource: { entry, extensionKeys },
    }, signer, metadata())).rejects.toThrow(TypeError);
    expect(signer).not.toHaveBeenCalled();
  });

  it('requires exactly one own subject or subjectSource before calling the signer', async () => {
    const signer = vi.fn(compactSigner);
    const subjectSource = { entry: { ...body().subject, data: null } };
    for (const manifest of [
      { contributor: body().contributor },
      { ...body(), subjectSource },
      { ...body(), subjectSource: undefined },
      { contributor: body().contributor, subject: undefined, subjectSource },
    ]) {
      await expect(signTrustManifest(manifest as never, signer, metadata())).rejects.toThrow(TypeError);
    }
    expect(signer).not.toHaveBeenCalled();
  });

  it('rejects malformed source and selection controls without invoking accessors or the signer', async () => {
    const signer = vi.fn(compactSigner);
    const entry = { ...body().subject, data: null };
    const sourceWithGetter = Object.defineProperty({ entry }, 'extensionKeys', {
      enumerable: true,
      get() { throw new Error('must not invoke selection accessor'); },
    });
    for (const subjectSource of [
      undefined,
      null,
      [],
      {},
      { entry: null },
      { entry, extensionKeys: 'example.com' },
      { entry, extensionKeys: [1] },
      { entry, extensionKeys: new Array(1) },
      sourceWithGetter,
    ]) {
      await expect(signTrustManifest({
        contributor: body().contributor,
        subjectSource,
      } as never, signer, metadata())).rejects.toThrow(TypeError);
    }
    expect(signer).not.toHaveBeenCalled();
  });

  it('rejects selected non-JSON values and accessors before calling the signer', async () => {
    const signer = vi.fn(compactSigner);
    for (const extensions of [
      { 'example.com': undefined },
      Object.defineProperty({}, 'example.com', {
        enumerable: true,
        get() { throw new Error('must not invoke extension accessor'); },
      }),
    ]) {
      await expect(signTrustManifest({
        contributor: body().contributor,
        subjectSource: {
          entry: { ...body().subject, data: null, extensions },
          extensionKeys: ['example.com'],
        },
      } as never, signer, metadata())).rejects.toThrow(TypeError);
    }
    expect(signer).not.toHaveBeenCalled();
  });

  it.each(['digest', 'url', 'both'] as const)('preserves explicit %s subject bindings, extension maps, and unknown JSON fields', async (binding) => {
    const digest = 'blake3:abcd';
    const url = 'https://EXAMPLE.com:443/a/../artifact%2f?q=%7E#part';
    const bindings = { digest: { digest }, url: { url }, both: { digest, url } };
    for (const extensionDigests of [{}, { 'example.com': 'custom+digest:abcd' }]) {
      const manifest = {
        ...body(),
        subject: {
          identifier: body().subject.identifier,
          type: body().subject.type,
          ...bindings[binding],
          extensionDigests,
          unknown: { subjectSource: 'covered' },
        },
        unknown: { subjectSource: { retained: true } },
      };
      const signed = await signTrustManifest(manifest, compactSigner, metadata());
      expect(signed.subject).toEqual(manifest.subject);
      expect(Object.hasOwn(signed.subject, 'extensionDigests')).toBe(true);
      expect((signed as unknown as { unknown: unknown }).unknown).toEqual(manifest.unknown);
      const payload = JSON.parse(new TextDecoder().decode(createTrustManifestSignaturePayload(signed)));
      expect(payload.subject).toEqual(manifest.subject);
      expect(payload.unknown).toEqual(manifest.unknown);
    }
  });

  it.each([
    { includeUrl: undefined, withDigest: true },
    { includeUrl: 'when-required', withDigest: true },
    { includeUrl: 'when-available', withDigest: true },
    { includeUrl: undefined, withDigest: false },
    { includeUrl: 'when-required', withDigest: false },
    { includeUrl: 'when-available', withDigest: false },
  ] as const)('captures all consumed inputs and default issuedAt before extension hashing yields: %j', async ({ includeUrl, withDigest }) => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const issuedAt = '2026-10-31T00:00:00.000Z';
      vi.setSystemTime(new Date(issuedAt));
      const entry = {
        identifier: body().subject.identifier,
        type: body().subject.type,
        ...(withDigest ? { digest: body().subject.digest } : {}),
        version: '',
        url: 'https://EXAMPLE.com:443/a/../artifact%2f',
        extensions: {
          'example.com/first': { value: 1 },
          'example.com/second': { value: 2 },
        },
      };
      const extensionKeys = ['example.com/first', 'example.com/second'];
      const attestation = { type: 'audit', uri: 'https://example.com/audit.json' };
      const manifest = {
        contributor: body().contributor,
        subjectSource: { entry, extensionKeys, ...(includeUrl === undefined ? {} : { includeUrl }) },
        attestations: [attestation],
        extensions: { 'example.com': { value: 3 } },
        unknown: { value: 4 },
      };
      const signatureMetadata: TrustManifestSignatureMetadata & { unknown: { value: number } } = {
        profile: 'custom',
        expiresAt: '2027-01-01T00:00:00Z',
        unknown: { value: 5 },
      };
      const signer = vi.fn(compactSigner);
      const pending = signTrustManifest(manifest, signer, signatureMetadata);
      // Mutate while native WebCrypto is pending, before the signer is called.
      expect(signer).not.toHaveBeenCalled();
      entry.identifier = 'urn:air:changed.example:agent:other';
      entry.type = 'text/plain';
      entry.digest = `sha256:${'1'.repeat(64)}`;
      entry.version = 'changed';
      entry.url = 'https://changed.example/artifact';
      manifest.subjectSource.includeUrl = includeUrl === 'when-available' ? 'when-required' : 'when-available';
      entry.extensions['example.com/first'].value = 10;
      entry.extensions['example.com/second'].value = 20;
      extensionKeys.splice(0, 2, 'example.com/missing');
      manifest.contributor = 'did:web:changed.example';
      attestation.uri = 'https://example.com/changed.json';
      manifest.extensions['example.com'].value = 30;
      manifest.unknown.value = 40;
      signatureMetadata.profile = 'changed';
      signatureMetadata.issuedAt = '2030-01-01T00:00:00Z';
      signatureMetadata.expiresAt = '2031-01-01T00:00:00Z';
      signatureMetadata.unknown.value = 50;
      vi.setSystemTime(new Date('2026-11-01T00:00:00Z'));

      const signed = await pending;
      expect(signed.subject).toEqual({
        identifier: body().subject.identifier,
        type: body().subject.type,
        ...(withDigest ? { digest: body().subject.digest } : {}),
        version: '',
        ...(!withDigest || includeUrl === 'when-available' ? { url: 'https://EXAMPLE.com:443/a/../artifact%2f' } : {}),
        extensionDigests: {
          'example.com/first': jsonDigest('{"value":1}'),
          'example.com/second': jsonDigest('{"value":2}'),
        },
      });
      expect(signed.contributor).toBe(body().contributor);
      expect(signed.attestations).toEqual([{ type: 'audit', uri: 'https://example.com/audit.json' }]);
      expect(signed.extensions).toEqual({ 'example.com': { value: 3 } });
      expect((signed as unknown as { unknown: unknown }).unknown).toEqual({ value: 4 });
      expect(signed.signature).toMatchObject({
        signer: body().contributor,
        profile: 'custom',
        issuedAt,
        expiresAt: '2027-01-01T00:00:00Z',
        unknown: { value: 5 },
      });
      expect(await checkTrustManifestSignature(signed, {
        publicKey: keys.publicKey.toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']),
        expectedAlgorithm: 'ES256',
      })).toEqual({ status: 'valid' });
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    {},
    { url: 'http://example.com/artifact' },
    { digest: body().subject.digest, url: '/artifact' },
    { digest: 'invalid', url: 'https://example.com/artifact' },
    { digest: undefined, url: 'https://example.com/artifact' },
    { url: undefined },
    { url: 42 },
  ])('rejects invalid explicit subject bindings before signing: %j', async (binding) => {
    const signer = vi.fn(compactSigner);
    await expect(signTrustManifest({
      contributor: body().contributor,
      subject: { identifier: body().subject.identifier, type: body().subject.type, ...binding },
    } as never, signer, metadata())).rejects.toThrow(TypeError);
    expect(signer).not.toHaveBeenCalled();
  });

  it('captures manifest content and metadata before asynchronous signing', async () => {
    const manifest = { ...body(), subject: { ...body().subject, url: 'https://EXAMPLE.com:443/artifact%2f' }, extensions: { 'example.com': { value: 1 } }, unknown: { signature: { jws: 'covered' } } };
    const signatureMetadata = metadata();
    let callbackPayload: Uint8Array | undefined;
    const signed = await signTrustManifest(manifest, async ({ payload, typ }) => {
      callbackPayload = payload;
      manifest.subject.url = 'https://changed.example/artifact';
      manifest.extensions['example.com'].value = 2;
      manifest.unknown.signature.jws = 'changed';
      signatureMetadata.issuedAt = '2030-01-01T00:00:00Z';
      const compact = await new CompactSign(payload).setProtectedHeader({ alg: 'ES256', typ }).sign(keys.privateKey);
      payload.fill(0);
      return compact;
    }, signatureMetadata);
    expect(callbackPayload?.every((byte) => byte === 0)).toBe(true);
    expect(signed.subject.url).toBe('https://EXAMPLE.com:443/artifact%2f');
    expect((signed.extensions?.['example.com'] as { value: number }).value).toBe(1);
    expect((signed as unknown as { unknown: unknown }).unknown).toEqual({ signature: { jws: 'covered' } });
    expect(signed.signature.issuedAt).toBe('2026-10-30T00:00:00Z');
    expect(await checkTrustManifestSignature(signed, { publicKey: keys.publicKey.toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']), expectedAlgorithm: 'ES256' })).toEqual({ status: 'valid' });
  });

  it('rejects a payload changed by the callback before signing', async () => {
    await expect(signTrustManifest(body(), ({ payload, typ }) => {
      payload.fill(0);
      return nodeJws(payload, { alg: 'ES256', typ });
    }, metadata())).rejects.toThrow(/payload must match/);
  });

  it('leaves cryptographic agreement to verification for already-detached output', async () => {
    const signed = await signTrustManifest(body(), ({ typ }) =>
      nodeJws(new Uint8Array([1]), { alg: 'ES256', typ }).replace(/\.[^.]+\./, '..'), metadata());
    expect(await checkTrustManifestSignature(signed, { publicKey: keys.publicKey.toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']), expectedAlgorithm: 'ES256' })).toEqual({ status: 'invalid_signature' });
  });

  it.each([
    { alg: 'none', typ: 'ai-catalog-trust-manifest+jws' },
    { alg: '', typ: 'ai-catalog-trust-manifest+jws' },
    { alg: 'ES256' },
    { alg: 'ES256', typ: 'wrong' },
    { alg: 'ES256', typ: 'ai-catalog-trust-manifest+jws', b64: true },
    { alg: 'ES256', typ: 'ai-catalog-trust-manifest+jws', b64: false },
    { alg: 'ES256', typ: 'ai-catalog-trust-manifest+jws', crit: [] },
    { alg: 'ES256', typ: 'ai-catalog-trust-manifest+jws', crit: ['typ'] },
    { alg: 'ES256', typ: 'ai-catalog-trust-manifest+jws', crit: ['absent'] },
  ] as Record<string, JsonValue>[])('rejects invalid or forbidden protected metadata: %j', async (header) => {
    await expect(signTrustManifest(body(), ({ payload }) => nodeJws(payload, header), metadata())).rejects.toThrow(TypeError);
  });

  it('requires encoded protected fields even when similarly named properties are inherited', async () => {
    Object.defineProperty(Object.prototype, 'alg', { value: 'ES256', configurable: true });
    Object.defineProperty(Object.prototype, 'typ', { value: 'ai-catalog-trust-manifest+jws', configurable: true });
    try {
      await expect(signTrustManifest(body(), ({ payload }) => ({
        protected: 'e30',
        payload: Buffer.from(payload).toString('base64url'),
        signature: 'AA',
      }), metadata())).rejects.toThrow(TypeError);
    } finally {
      Reflect.deleteProperty(Object.prototype, 'alg');
      Reflect.deleteProperty(Object.prototype, 'typ');
    }
  });

  it('does not restrict authoring to the verification helper algorithm', async () => {
    const signed = await signTrustManifest(body(), ({ payload, typ }) => {
      const compact = nodeJws(payload, { alg: 'custom-algorithm', typ });
      return compact;
    }, { ...metadata(), profile: 'custom' });
    expect(signed.signature.profile).toBe('custom');
  });

  it('rejects flattened unprotected headers and mismatched payloads', async () => {
    for (const malformed of [
      { protected: Buffer.from('{"alg":"ES256","typ":"ai-catalog-trust-manifest+jws"}').toString('base64url'), payload: 'AA', signature: 'AA' },
      { protected: 'e30', payload: 'AA', signature: 'AA', header: {} },
      { payload: 'AA', signature: 'AA' },
    ]) {
      await expect(signTrustManifest(body(), () => malformed, metadata())).rejects.toThrow(TypeError);
    }
  });

  it.each(['a.b.c.d', 'e30..AA=', 'e31..AA', '.e30.AA', 'e30..', `${Buffer.from('{').toString('base64url')}..AA`])('rejects malformed callback JWS %s', async (jws) => {
    await expect(signTrustManifest(body(), () => jws, metadata())).rejects.toThrow(TypeError);
  });

  it('does not invoke the signer with invalid, already-signed, or hostile authoring inputs', async () => {
    const signer = vi.fn(compactSigner);
    const invalidBodies = [
      { ...body(), signature: { ...metadata(), signer: body().contributor, jws: '' } },
      { contributor: body().contributor },
      { ...body(), contributor: 'not an absolute URI' },
      Object.defineProperty(body(), 'contributor', { get() { throw new Error('getter invoked'); } }),
    ];
    for (const invalid of invalidBodies) {
      await expect(signTrustManifest(invalid as ReturnType<typeof body>, signer, metadata())).rejects.toThrow(TypeError);
    }
    await expect(signTrustManifest(body(), signer, { ...metadata(), signer: 'other' } as ReturnType<typeof metadata>)).rejects.toThrow(TypeError);
    await expect(signTrustManifest(body(), signer, { ...metadata(), expiresAt: '2026-10-29T00:00:00Z' })).rejects.toThrow(TypeError);
    expect(signer).not.toHaveBeenCalled();
  });

  it('preserves callback errors', async () => {
    const failure = new Error('signing service unavailable');
    await expect(signTrustManifest(body(), () => { throw failure; }, metadata())).rejects.toBe(failure);
  });

  it('accepts non-I-JSON Unicode only in the omitted additionalSignatures value', async () => {
    const signed = await signTrustManifest({
      ...body(),
      additionalSignatures: { arbitrary: '\ud800' },
    }, compactSigner, metadata());
    expect((signed.additionalSignatures as { arbitrary: string }).arbitrary).toBe('\ud800');
    expect(await checkTrustManifestSignature(signed, {
      publicKey: keys.publicKey.toCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']),
      expectedAlgorithm: 'ES256',
    })).toEqual({ status: 'valid' });

    const signer = vi.fn(compactSigner);
    for (const manifest of [
      { ...body(), unknown: '\ud800' },
      { ...body(), extensions: { 'example.com': { additionalSignatures: '\ud800' } } },
    ]) {
      await expect(signTrustManifest(manifest, signer, metadata())).rejects.toThrow(TypeError);
    }
    expect(signer).not.toHaveBeenCalled();
  });

  it('excludes only top-level additional signatures from its signing payload', async () => {
    const manifest = { ...body(), additionalSignatures: { arbitrary: true }, extensions: { 'example.com': { additionalSignatures: 'covered' } } };
    const signed = await signTrustManifest(manifest, compactSigner, metadata());
    const payload = JSON.parse(new TextDecoder().decode(createTrustManifestSignaturePayload(signed)));
    expect(payload.additionalSignatures).toBeUndefined();
    expect(payload.extensions['example.com'].additionalSignatures).toBe('covered');
    expect(payload.signature.jws).toBeUndefined();
    expect(payload.signature.signer).toBe(manifest.contributor);
  });
});

// Public callbacks accept native jose serialization types without adapters.
const nativeFlattenedSigner: TrustManifestSigner = ({ payload, typ }) =>
  new FlattenedSign(payload).setProtectedHeader({ alg: 'ES256', typ }).sign(keys.privateKey);
void nativeFlattenedSigner;
const standardResult: JwsSigningResult = { payload: 'AA', signature: 'AA' };
void standardResult;
const inlineEntry: CatalogEntry = { ...body().subject, data: {} };
void inlineEntry;
