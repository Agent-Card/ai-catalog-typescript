import { encodeBase64Url, decodeBase64Url } from './bytes.js';

import type {
  CatalogEntry,
  JsonValue,
  SignedTrustManifest,
  TrustManifest,
  TrustSubject,
} from '../types.js';
import {
  canonicalizeJsonValueToBytes,
  createDigest,
  createTrustManifestSignaturePayload,
} from '../verification.js';
import { preflightJsonValue } from './json-value.js';
import { absoluteHttpsUrlSchema, concreteTrustManifestSchema } from './schemas.js';

const signatureTyp = 'ai-catalog-trust-manifest+jws';
const strictUtf8Decoder = new TextDecoder('utf-8', { fatal: true });

/** Manifest content to sign with an explicitly supplied subject. */
export type UnsignedTrustManifest = Omit<TrustManifest, 'signature' | 'subject'> & {
  subject: TrustSubject;
  signature?: never;
};

/** Shared contributor and claim fields, without a subject or signature. */
export type TrustManifestContent = Omit<TrustManifest, 'signature' | 'subject'> & {
  subject?: never;
  signature?: never;
};

/** Manifest input whose subject will be constructed from an entry. */
export type TrustManifestWithSubjectSource = TrustManifestContent & {
  subjectSource: {
    /**
     * Supplies the subject's identifier, type, present version and digest, and
     * the URL selected by `includeUrl`. Entries with `data` require a declared digest.
     */
    entry: CatalogEntry;
    /** Exact entry extension keys to endorse with JCS/SHA-256 digests; defaults to none. */
    extensionKeys?: readonly string[];
    /**
     * Controls URL inclusion; defaults to `when-required`.
     *
     * `when-required` includes the entry's URL only when its digest is absent.
     * `when-available` also includes an entry's `url` alongside its digest.
     * Both modes copy any present digest; entries with `data` remain digest-only.
     *
     * Included URLs must be absolute HTTPS URLs and are copied exactly, without
     * normalization. An invalid included URL rejects before the signing callback.
     */
    includeUrl?: 'when-required' | 'when-available';
  };
};

/** Signature metadata; the signer is derived from the manifest's contributor. */
export interface TrustManifestSignatureMetadata {
  /** Defaults to `did-web-v1`. */
  profile?: string;
  /** Defaults to the current time, captured before the signing callback. */
  issuedAt?: string;
  expiresAt?: string;
  signer?: never;
  jws?: never;
}

/** A compact (attached or detached) or flattened JWS serialization. */
export type JwsSigningResult = string | {
  protected?: string;
  payload: string;
  signature: string;
};

/** Canonical payload bytes and the required protected JWS type. */
export interface TrustManifestSigningInput {
  payload: Uint8Array;
  typ: typeof signatureTyp;
}

/** Creates a JWS over the exact supplied payload using caller-selected keys. */
export type TrustManifestSigner = (
  input: TrustManifestSigningInput,
) => JwsSigningResult | PromiseLike<JwsSigningResult>;

function cloneJson(value: JsonValue): JsonValue {
  if (Array.isArray(value)) {
    const result: JsonValue[] = [];
    for (let index = 0; index < value.length; index += 1) {
      result.push(cloneJson(value[index] as JsonValue));
    }
    return result;
  }
  if (value !== null && typeof value === 'object') {
    const result: Record<string, JsonValue> = Object.create(null);
    for (const key of Object.keys(value)) {
      Object.defineProperty(result, key, {
        value: cloneJson(value[key] as JsonValue),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return result;
  }
  return value;
}

function snapshotJson(
  value: unknown,
  requireIJsonStrings = true,
): JsonValue {
  const issue = preflightJsonValue(value, {
    allowOwnProtoMember: true,
    requireIJsonStrings,
  });
  if (issue) {
    const ErrorClass = issue.code === 'resource_limit' ? RangeError : TypeError;
    throw new ErrorClass(issue.message);
  }
  return cloneJson(value as JsonValue);
}

function plainObject(value: unknown, name: string): Record<string, unknown> {
  if (
    value === null || typeof value !== 'object' || Array.isArray(value) ||
    (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)
  ) {
    throw new TypeError(`${name} must be a plain JSON object.`);
  }
  return value as Record<string, unknown>;
}

function snapshotObject(
  value: unknown,
  name: string,
  requireIJsonStrings = true,
): Record<string, JsonValue> {
  return plainObject(snapshotJson(value, requireIJsonStrings), name) as Record<string, JsonValue>;
}

function ownDataProperty(value: object, field: string, name: string): PropertyDescriptor | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(value, field);
  if (descriptor && (!descriptor.enumerable || !('value' in descriptor))) {
    throw new TypeError(`${name}.${field} must be an enumerable own data property.`);
  }
  return descriptor;
}

function captureSubjectSource(value: unknown): {
  subject: Record<string, JsonValue>;
  extensionBytes: [string, Uint8Array][];
} {
  const source = plainObject(value, 'subjectSource');
  const entry = plainObject(ownDataProperty(source, 'entry', 'subjectSource')?.value, 'subjectSource.entry');
  const urlSelection = ownDataProperty(source, 'includeUrl', 'subjectSource');
  const includeUrl = urlSelection ? urlSelection.value : 'when-required';
  if (includeUrl !== 'when-required' && includeUrl !== 'when-available') {
    throw new TypeError('subjectSource.includeUrl must be when-required or when-available.');
  }
  const subject: Record<string, JsonValue> = {};
  for (const field of ['identifier', 'type', 'digest', 'version']) {
    const descriptor = ownDataProperty(entry, field, 'entry');
    if (!descriptor && (field === 'digest' || field === 'version')) continue;
    if (!descriptor || typeof descriptor.value !== 'string') {
      throw new TypeError(`entry.${field} must be an enumerable own string property.`);
    }
    subject[field] = descriptor.value;
  }
  const requiresUrl = !Object.hasOwn(subject, 'digest');
  if (requiresUrl || includeUrl === 'when-available') {
    const descriptor = ownDataProperty(entry, 'url', 'entry');
    if (descriptor) {
      if (!absoluteHttpsUrlSchema.safeParse(descriptor.value).success) {
        throw new TypeError('entry.url must be an absolute HTTPS URL.');
      }
      subject.url = descriptor.value as string;
    } else if (requiresUrl) {
      throw new TypeError('entry.url is required when entry.digest is absent.');
    }
  }
  const extensionBytes: [string, Uint8Array][] = [];
  const selection = ownDataProperty(source, 'extensionKeys', 'subjectSource');
  if (!selection) return { subject, extensionBytes };
  const keys = snapshotJson(selection.value);
  if (!Array.isArray(keys) || !keys.every((key): key is string => typeof key === 'string')) {
    throw new TypeError('subjectSource.extensionKeys must be an array of strings.');
  }
  if (keys.length === 0) return { subject, extensionBytes };
  const extensionMember = ownDataProperty(entry, 'extensions', 'entry');
  const extensions = extensionMember
    ? plainObject(extensionMember.value, 'entry.extensions')
    : Object.create(null) as Record<string, unknown>;
  for (const key of new Set(keys)) {
    const descriptor = ownDataProperty(extensions, key, 'entry.extensions');
    if (!descriptor) {
      throw new TypeError(`Requested entry extension ${JSON.stringify(key)} is absent from entry.extensions.`);
    }
    // Capture every selected value before any digest await, without inspecting siblings.
    extensionBytes.push([key, canonicalizeJsonValueToBytes(descriptor.value as JsonValue)]);
  }
  return { subject, extensionBytes };
}

function rejectOwn(value: object, names: string[], name: string): void {
  for (const field of names) {
    if (Object.hasOwn(value, field)) {
      throw new TypeError(`${name}.${field} must be absent.`);
    }
  }
}

function base64UrlSegment(value: unknown, name: string): string {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    value.length % 4 === 1 ||
    encodeBase64Url(decodeBase64Url(value)) !== value
  ) {
    throw new TypeError(`The JWS ${name} must be canonical unpadded base64url.`);
  }
  return value;
}

function detachJws(value: unknown, expectedPayload: string): string {
  let protectedSegment: unknown;
  let payloadSegment: unknown;
  let signatureSegment: unknown;
  let detached = false;
  if (typeof value === 'string') {
    const parts = value.split('.');
    if (parts.length !== 3) {
      throw new TypeError('The signing callback must return a compact or flattened JWS.');
    }
    [protectedSegment, payloadSegment, signatureSegment] = parts;
    detached = payloadSegment === '';
  } else {
    const result = snapshotObject(value, 'JWS');
    rejectOwn(result, ['header'], 'JWS');
    for (const field of ['protected', 'payload', 'signature']) {
      if (!Object.hasOwn(result, field)) {
        throw new TypeError(`The flattened JWS must contain its own ${field} member.`);
      }
    }
    protectedSegment = result.protected;
    payloadSegment = result.payload;
    signatureSegment = result.signature;
  }
  const encodedHeader = base64UrlSegment(protectedSegment, 'protected header');
  const encodedSignature = base64UrlSegment(signatureSegment, 'signature');
  if (!detached && payloadSegment !== expectedPayload) {
    throw new TypeError('The JWS payload must match the bytes supplied to the signing callback.');
  }
  let header: Record<string, JsonValue>;
  try {
    const decoded: unknown = JSON.parse(
      strictUtf8Decoder.decode(decodeBase64Url(encodedHeader)),
    );
    header = snapshotObject(decoded, 'JWS protected header');
  } catch (cause) {
    throw new TypeError('The protected JWS header must be a UTF-8 JSON object.', { cause });
  }
  if (typeof header.alg !== 'string' || header.alg.length === 0 || header.alg === 'none') {
    throw new TypeError('The protected JWS alg must name a signature algorithm other than none.');
  }
  if (header.typ !== signatureTyp) {
    throw new TypeError(`The protected JWS typ must be ${signatureTyp}.`);
  }
  if (Object.hasOwn(header, 'b64')) {
    throw new TypeError('AI Catalog signatures forbid the protected b64 parameter.');
  }
  if (Object.hasOwn(header, 'crit')) {
    const critical = header.crit;
    const registered = new Set(['alg', 'jku', 'jwk', 'kid', 'x5u', 'x5c', 'x5t', 'x5t#S256', 'typ', 'cty', 'crit']);
    if (
      !Array.isArray(critical) ||
      critical.length === 0 ||
      critical.some((field) => typeof field !== 'string' || field.length === 0 || registered.has(field) || !Object.hasOwn(header, field)) ||
      new Set(critical).size !== critical.length
    ) {
      throw new TypeError('The protected JWS crit declaration is invalid.');
    }
  }
  return `${encodedHeader}..${encodedSignature}`;
}

/**
 * Signs a Trust Manifest using caller-supplied signing code.
 *
 * Supply exactly one of `subject` and `subjectSource`. An explicit subject
 * must contain a digest, an absolute HTTPS URL, or both. `subjectSource` copies
 * the entry's identifier, type, present version, and any declared digest.
 * Its `includeUrl` defaults to `when-required`, including the URL when the
 * digest is absent; `when-available` also includes an entry's `url` alongside
 * its digest. Included URLs must be absolute HTTPS URLs and are copied exactly,
 * without normalization. Entries with `data` require a declared digest.
 *
 * Requested `extensionKeys` add JCS/SHA-256 digests of the complete entry
 * extension values. Omitted or empty `extensionKeys` endorses no extensions.
 * `subjectSource` is consumed and does not appear in the returned manifest.
 * No artifact is fetched or hashed.
 *
 * Omitted `profile` defaults to `did-web-v1`; omitted `issuedAt` uses the current
 * time. Consumed inputs are captured before asynchronous work; unrelated entry
 * fields and unselected entry extensions are not traversed. The callback receives
 * canonical payload bytes and supplies the required protected type in its JWS header.
 * Attached payloads are checked and detached; already-detached JWS values must
 * have been signed over those exact bytes. This helper does not verify the
 * cryptographic signature, authenticate a key, or enforce current acceptance.
 *
 * @throws {TypeError} Before invoking the signing callback if a requested
 * extension is absent from `entry.extensions`, an included URL is invalid,
 * or subject selection is invalid.
 */
export async function signTrustManifest(
  input: (UnsignedTrustManifest & { subjectSource?: never }) | TrustManifestWithSubjectSource,
  createJws: TrustManifestSigner,
  signatureMetadata?: TrustManifestSignatureMetadata,
): Promise<SignedTrustManifest> {
  if (typeof createJws !== 'function') {
    throw new TypeError('createJws must be a function.');
  }
  const supplied = plainObject(input, 'manifest');
  const sourceDescriptor = ownDataProperty(supplied, 'subjectSource', 'manifest');
  if (Object.hasOwn(supplied, 'subject') === (sourceDescriptor !== undefined)) {
    throw new TypeError('The manifest must contain exactly one of subject and subjectSource.');
  }
  // Separate the construction instruction before recursively capturing manifest data.
  const descriptors = Object.getOwnPropertyDescriptors(supplied);
  delete descriptors.subjectSource;
  const manifest = snapshotObject(Object.create(null, descriptors), 'manifest', false);
  rejectOwn(manifest, ['signature'], 'manifest');
  if (!Object.hasOwn(manifest, 'contributor')) {
    throw new TypeError('The manifest must contain its own contributor.');
  }
  const metadata = snapshotObject(
    signatureMetadata === undefined ? {} : signatureMetadata,
    'signatureMetadata',
  );
  rejectOwn(metadata, ['signer', 'jws'], 'signatureMetadata');
  if (!Object.hasOwn(metadata, 'profile')) metadata.profile = 'did-web-v1';
  if (!Object.hasOwn(metadata, 'issuedAt')) metadata.issuedAt = new Date().toISOString();
  if (sourceDescriptor) {
    const { subject, extensionBytes } = captureSubjectSource(sourceDescriptor.value);
    if (extensionBytes.length > 0) {
      const extensionDigests: Record<string, JsonValue> = Object.create(null);
      for (const [key, bytes] of extensionBytes) {
        extensionDigests[key] = await createDigest(bytes);
      }
      subject.extensionDigests = extensionDigests;
    }
    manifest.subject = subject;
  }
  const signature = {
    ...metadata,
    signer: manifest.contributor,
    jws: '',
  };
  const completed = { ...manifest, signature };
  const validation = concreteTrustManifestSchema.safeParse(completed);
  if (!validation.success) {
    throw new TypeError('The manifest and signature metadata must form a valid signed Trust Manifest.', { cause: validation.error });
  }
  const signed = completed as unknown as SignedTrustManifest;
  const payload = createTrustManifestSignaturePayload(signed);
  const expectedPayload = encodeBase64Url(payload);
  const result = await createJws({ payload: new Uint8Array(payload), typ: signatureTyp });
  signed.signature.jws = detachJws(result, expectedPayload);
  return signed;
}
