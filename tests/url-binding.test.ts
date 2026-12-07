import { Buffer } from 'node:buffer';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  CatalogParseError,
  CatalogValidationError,
  type CatalogEntry,
  type CatalogEntryWithUrl,
  type TrustManifest,
  type TrustSubject,
} from '../src/index.js';
import { resolveDidWeb } from '../src/internal/did-web.js';
import {
  canonicalizeJsonValueToBytes,
  checkEntryEndorsementWithKey,
  checkEntryEndorsements,
  createTrustManifestSignaturePayload,
  type EntryEndorsementWithKeyCheckOptions,
} from '../src/verification.js';

vi.mock('../src/internal/did-web.js', () => ({ resolveDidWeb: vi.fn() }));

const publisher = 'did:web:example.com';
const assessor = 'did:web:assessor.example';
const identifier = 'urn:air:example.com:agent:billing';
const type = 'application/json';
const url = 'https://cdn.example.com/Artifacts%2Fbilling';
const artifact = new Uint8Array([1, 2, 3]);
const nowMs = Date.parse('2026-10-31T12:00:00Z');
const keys = new Map([publisher, assessor].map(identity => [
  identity, generateKeyPairSync('ec', { namedCurve: 'prime256v1' }),
]));
const resolver = vi.mocked(resolveDidWeb);

function keysFor(identity = publisher) {
  const pair = keys.get(identity);
  if (!pair) throw new Error('Unknown fixture identity');
  return pair;
}

function documentFor(identity: string) {
  return {
    id: identity,
    verificationMethod: [{
      id: `${identity}#key`,
      controller: identity,
      type: 'JsonWebKey2020',
      publicKeyJwk: keysFor(identity).publicKey.export({ format: 'jwk' }),
    }],
    assertionMethod: [`${identity}#key`],
  };
}

function digestOf(bytes: Uint8Array) {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

function manifestFor(
  subject: TrustSubject = { identifier, type, url },
  contributor = publisher,
): TrustManifest {
  const input = {
    contributor,
    subject,
    signature: {
      signer: contributor,
      profile: 'did-web-v1',
      issuedAt: '2026-01-01T00:00:00Z',
      jws: '',
    },
  };
  const protectedSegment = Buffer.from(JSON.stringify({
    alg: 'ES256',
    typ: 'ai-catalog-trust-manifest+jws',
    kid: `${contributor}#key`,
  })).toString('base64url');
  const payload = Buffer.from(createTrustManifestSignaturePayload(input)).toString('base64url');
  const signature = sign('sha256', Buffer.from(`${protectedSegment}.${payload}`), {
    key: keysFor(contributor).privateKey,
    dsaEncoding: 'ieee-p1363',
  }).toString('base64url');
  return {
    ...input,
    signature: { ...input.signature, jws: `${protectedSegment}..${signature}` },
  };
}

function entryFor(manifests: TrustManifest[] = []): CatalogEntryWithUrl {
  return { identifier, type, url, trustManifests: manifests };
}

function keyOptions(contributor = publisher): EntryEndorsementWithKeyCheckOptions {
  return {
    publicKey: keysFor(contributor).publicKey.toCryptoKey(
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'],
    ),
    expectedAlgorithm: 'ES256',
    nowMs,
  };
}

beforeEach(() => {
  resolver.mockReset();
  resolver.mockImplementation(async identity => documentFor(identity));
});

describe('URL-only entry endorsements', () => {
  it('authenticates each contributor and distinguishes publisher authority without artifact bytes', async () => {
    const manifests = [manifestFor(), manifestFor({ identifier, type, url }, assessor)];
    const entry: CatalogEntry = entryFor(manifests);
    await expect(checkEntryEndorsements(entry, { nowMs })).resolves.toEqual({
      status: 'checked',
      manifests: manifests.map(manifest => ({
        manifest,
        status: 'passed',
        isPublisherEndorsement: manifest.contributor === publisher,
        extensionChecks: {},
      })),
    });
    expect(resolver.mock.calls.map(([identity]) => identity)).toEqual([publisher, assessor]);
  });

  it('checks an unattached URL-only manifest with a supplied key without resolving its contributor', async () => {
    const entry: CatalogEntry = entryFor();
    delete entry.trustManifests;
    await expect(checkEntryEndorsementWithKey(
      entry, manifestFor({ identifier, type, url }, assessor), keyOptions(assessor),
    )).resolves.toEqual({ status: 'passed', extensionChecks: {} });
    expect(resolver).not.toHaveBeenCalled();
  });

  it.each([false, true])('requires bytes before manifest selection (empty selection: %s)', async emptySelection => {
    const entry: CatalogEntry = {
      ...entryFor([null as unknown as TrustManifest, manifestFor()]),
      digest: digestOf(artifact),
    };
    await expect(checkEntryEndorsements(entry, {
      nowMs,
      ...(emptySelection ? { contributors: [] } : {}),
    })).resolves.toEqual({ status: 'artifact_bytes_required' });
    expect(resolver).not.toHaveBeenCalled();
  });

  it('requires bytes even when there are no attached manifests', async () => {
    const entry: CatalogEntry = { ...entryFor(), digest: digestOf(artifact) };
    await expect(checkEntryEndorsements(entry)).resolves.toEqual({ status: 'artifact_bytes_required' });
    expect(resolver).not.toHaveBeenCalled();
  });
});

describe.each(['automatic', 'supplied key'] as const)('%s URL binding conformance', mode => {
  function check(entry: CatalogEntry, manifest: TrustManifest, bytes?: Uint8Array) {
    if (mode === 'supplied key') {
      return bytes === undefined
        ? checkEntryEndorsementWithKey(entry, manifest, keyOptions())
        : checkEntryEndorsementWithKey(entry as CatalogEntryWithUrl, bytes, manifest, keyOptions());
    }
    entry.trustManifests = [manifest];
    return bytes === undefined
      ? checkEntryEndorsements(entry, { nowMs })
      : checkEntryEndorsements(entry as CatalogEntryWithUrl, bytes, { nowMs });
  }

  async function manifestResult(entry: CatalogEntry, manifest: TrustManifest, bytes?: Uint8Array) {
    const result = await check(entry, manifest, bytes);
    if (mode === 'supplied key') {
      expect(resolver).not.toHaveBeenCalled();
      return result;
    }
    expect(result.status).toBe('checked');
    if (result.status !== 'checked') throw new Error('Expected a completed entry report');
    expect(result.manifests).toHaveLength(1);
    const first = result.manifests[0];
    if (!first) throw new Error('Expected a manifest result');
    return first;
  }

  async function expectInvalidBinding(
    entry: CatalogEntry,
    manifest: TrustManifest,
    field: 'url' | 'digest',
    bytes?: Uint8Array,
  ) {
    const result = await manifestResult(entry, manifest, bytes);
    expect(result.status).toBe('invalid_manifest');
    if (result.status !== 'invalid_manifest') throw new Error('Expected an invalid manifest');
    expect(result.error).toBeInstanceOf(CatalogValidationError);
    expect(result.error.issues).toContainEqual(expect.objectContaining({ path: ['subject', field] }));
    expect(resolver).not.toHaveBeenCalled();
  }

  it('passes when both the declared digest and exact URL match', async () => {
    const digest = digestOf(artifact);
    const entry = { ...entryFor(), digest };
    const manifest = manifestFor({ identifier, type, digest, url });
    expect(await manifestResult(entry, manifest, artifact)).toMatchObject({ status: 'passed', extensionChecks: {} });
  });

  it('also accepts supplied bytes for a URL-only binding', async () => {
    expect(await manifestResult(entryFor(), manifestFor(), artifact)).toMatchObject({ status: 'passed' });
  });

  it('continues to accept a digest-only subject for a URL entry', async () => {
    const digest = digestOf(artifact);
    expect(await manifestResult(
      { ...entryFor(), digest }, manifestFor({ identifier, type, digest }), artifact,
    )).toMatchObject({ status: 'passed', extensionChecks: {} });
  });

  it.each([
    ['different location', 'https://elsewhere.example/artifact'],
    ['host case', 'https://CDN.example.com/Artifacts%2Fbilling'],
    ['path case', 'https://cdn.example.com/artifacts%2Fbilling'],
    ['percent-escape case', 'https://cdn.example.com/Artifacts%2fbilling'],
    ['decoded escape', 'https://cdn.example.com/Artifacts/billing'],
    ['trailing slash', `${url}/`],
  ])('rejects a subject URL with %s at subject.url', async (_label, subjectUrl) => {
    await expectInvalidBinding(entryFor(), manifestFor({ identifier, type, url: subjectUrl }), 'url');
  });

  it.each([
    url.replace('https:', 'http:'),
    '/Artifacts%2Fbilling',
  ])('requires absolute HTTPS even when entry and subject both declare %s', async invalidUrl => {
    await expectInvalidBinding(
      { ...entryFor(), url: invalidUrl }, manifestFor({ identifier, type, url: invalidUrl }), 'url',
    );
  });

  it('authenticates the URL declaration in the signed payload', async () => {
    const manifest = manifestFor();
    if (!manifest.subject) throw new Error('Expected a signed subject');
    manifest.subject.url = `${url}/changed`;
    expect(await manifestResult({ ...entryFor(), url: manifest.subject.url }, manifest)).toMatchObject({ status: 'invalid_signature' });
  });

  it('does not let a matching digest excuse a mismatching URL', async () => {
    const digest = digestOf(artifact);
    await expectInvalidBinding(
      { ...entryFor(), digest }, manifestFor({ identifier, type, digest, url: `${url}/` }), 'url', artifact,
    );
  });

  it('does not let a matching URL excuse a different subject digest', async () => {
    await expectInvalidBinding(
      { ...entryFor(), digest: digestOf(artifact) },
      manifestFor({ identifier, type, digest: digestOf(new Uint8Array([9])), url }),
      'digest', artifact,
    );
  });

  it.each(['entry only', 'subject only'] as const)('requires digest presence symmetry: %s', async declaration => {
    const digest = digestOf(artifact);
    const entry = entryFor();
    if (declaration === 'entry only') entry.digest = digest;
    const manifest = manifestFor({ identifier, type, url, ...(declaration === 'subject only' ? { digest } : {}) });
    await expectInvalidBinding(entry, manifest, 'digest', declaration === 'entry only' ? artifact : undefined);
  });

  it('checks selected artifact content even when the URL and extension digest match', async () => {
    const digest = digestOf(artifact);
    const entry = { ...entryFor(), digest, extensions: { policy: true } };
    const manifest = manifestFor({
      identifier, type, digest, url,
      extensionDigests: { policy: digestOf(canonicalizeJsonValueToBytes(true)) },
    });
    await expect(check(entry, manifest, new Uint8Array([9]))).resolves.toEqual({ status: 'artifact_digest_mismatch' });
    expect(resolver).not.toHaveBeenCalled();
  });

  it.each(['valid', 'malformed'] as const)('returns missing bytes before evaluating a %s manifest', async kind => {
    const manifest = kind === 'valid'
      ? manifestFor({ identifier, type, url, digest: digestOf(artifact) })
      : null as unknown as TrustManifest;
    await expect(check({ ...entryFor(), digest: digestOf(artifact) }, manifest)).resolves.toEqual({ status: 'artifact_bytes_required' });
    expect(resolver).not.toHaveBeenCalled();
  });

  it.each([
    ['sha256:zz', { status: 'invalid_digest' }],
    ['sha256:00', { status: 'invalid_digest' }],
    ['future:00', { status: 'digest_algorithm_not_implemented', algorithm: 'future' }],
  ] as const)('classifies %s before requesting bytes or evaluating manifests', async (digest, expected) => {
    await expect(check(
      { ...entryFor(), digest }, null as unknown as TrustManifest,
    )).resolves.toEqual(expected);
    expect(resolver).not.toHaveBeenCalled();
  });

  it.each(['url', 'digest'] as const)('returns invalid_entry for a structurally invalid %s before requesting bytes', async field => {
    const entry = { ...entryFor(), digest: digestOf(artifact), [field]: 42 } as unknown as CatalogEntry;
    const result = await check(entry, manifestFor());
    expect(result.status).toBe('invalid_entry');
    if (result.status !== 'invalid_entry') throw new Error('Expected an invalid entry');
    expect(result.error).toBeInstanceOf(CatalogParseError);
    expect(result.error.issues.length).toBeGreaterThan(0);
    expect(resolver).not.toHaveBeenCalled();
  });

  it.each([true, false])('hashes an explicitly supplied empty byte array (matching digest: %s)', async matches => {
    const empty = new Uint8Array();
    const digest = digestOf(matches ? empty : artifact);
    const entry = { ...entryFor(), digest };
    const manifest = manifestFor({ identifier, type, digest, url });
    if (matches) {
      expect(await manifestResult(entry, manifest, empty)).toMatchObject({ status: 'passed' });
    } else {
      await expect(check(entry, manifest, empty)).resolves.toEqual({ status: 'artifact_digest_mismatch' });
      expect(resolver).not.toHaveBeenCalled();
    }
  });

  it('checks URL-only extension digests independently of artifact endorsement', async () => {
    const trueDigest = digestOf(canonicalizeJsonValueToBytes(true));
    const entry = { ...entryFor(), extensions: { matching: true, changed: false, unselected: 42 } };
    const manifest = manifestFor({
      identifier, type, url,
      extensionDigests: { matching: trueDigest, changed: trueDigest, absent: trueDigest },
    });
    const result = await manifestResult(entry, manifest);
    expect(result).toMatchObject({
      status: 'passed',
      extensionChecks: {
        matching: { status: 'match' },
        changed: { status: 'mismatch' },
        absent: { status: 'not_in_entry' },
      },
    });
    if (result.status !== 'passed') throw new Error('Expected a passing endorsement');
    expect(Object.keys(result.extensionChecks).sort()).toEqual(['absent', 'changed', 'matching']);
  });

  it.each([false, true])('captures the entry URL and signed manifest before awaiting (digest present: %s)', async withDigest => {
    const binding = { identifier, type, url, ...(withDigest ? { digest: digestOf(artifact) } : {}) };
    const manifest = manifestFor(binding);
    const captured = structuredClone(manifest);
    const entry = { ...entryFor(), ...(withDigest ? { digest: digestOf(artifact) } : {}) };
    const pending = check(entry, manifest, withDigest ? artifact : undefined);
    entry.url = 'https://mutated.example/entry';
    if (!manifest.subject || !manifest.signature) throw new Error('Expected a signed subject');
    manifest.subject.url = 'https://mutated.example/subject';
    manifest.signature.jws = 'mutated';
    const result = await pending;
    if (mode === 'automatic') {
      expect(result).toEqual({
        status: 'checked',
        manifests: [{ status: 'passed', manifest: captured, isPublisherEndorsement: true, extensionChecks: {} }],
      });
    } else {
      expect(result).toEqual({ status: 'passed', extensionChecks: {} });
      expect(resolver).not.toHaveBeenCalled();
    }
  });

  it('rejects a wrongly typed supplied artifact argument with TypeError', async () => {
    const entry = entryFor();
    const manifest = manifestFor();
    const wrongBytes = 'bytes' as unknown as Uint8Array;
    const pending = mode === 'automatic'
      ? checkEntryEndorsements(entry, wrongBytes, { nowMs })
      : checkEntryEndorsementWithKey(entry, wrongBytes, manifest, keyOptions());
    await expect(pending).rejects.toBeInstanceOf(TypeError);
    expect(resolver).not.toHaveBeenCalled();
  });

  it('rejects invalid no-byte options with TypeError', async () => {
    const entry: CatalogEntry = entryFor([manifestFor()]);
    const pending = mode === 'automatic'
      ? checkEntryEndorsements(entry, { nowMs: NaN })
      : checkEntryEndorsementWithKey(entry, manifestFor(), { ...keyOptions(), nowMs: NaN });
    await expect(pending).rejects.toBeInstanceOf(TypeError);
    expect(resolver).not.toHaveBeenCalled();
  });

  it('rejects the provided-bytes form for inline entries with TypeError', async () => {
    const data = { enabled: true };
    const digest = digestOf(canonicalizeJsonValueToBytes(data));
    const entry: CatalogEntry = { identifier, type, data, digest };
    const manifest = manifestFor({ identifier, type, digest });
    await expect(check(entry, manifest, artifact)).rejects.toBeInstanceOf(TypeError);
    expect(resolver).not.toHaveBeenCalled();
  });
});
