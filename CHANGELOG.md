# Changelog

## Unreleased

- `checkCatalogEndorsement()` authenticates a catalog snapshot as an endorsement by its declared operator using the `did:web` Catalog Profile. `checkCatalogEndorsementWithKey()` checks catalog structure, root signature declarations, signature, and time using a caller-supplied key, leaving profile enforcement, key authentication and authorization, and catalog authorization to the caller.
- Entry verification APIs are renamed: `checkCatalogEntry()` is now `checkEntryEndorsements()`, and `checkCatalogEntryTrustManifest()` is now `checkEntryEndorsementWithKey()`. Their associated options and result types use the corresponding new names.
- Trust Manifests support artifact binding by digest, exact absolute HTTPS URL, or both. Passing entry endorsements use `status: 'passed'` and require every declared binding to pass. URL-only endorsements authenticate a location without binding its current bytes.
- Both entry endorsement checkers accept URL entries without artifact bytes. Entries without a digest need no bytes; URL entries with a digest return top-level `artifact_bytes_required` when bytes are omitted, before manifest evaluation.
- Trust Manifests can now endorse complete entry extension values through `subject.extensionDigests`. Both entry endorsement checkers evaluate every declared extension digest and report independent results. `endorsesExtension()` selects passing manifest results with a matching extension digest.
- `signTrustManifest()` accepts `subject` or `subjectSource` in its first argument. With `subjectSource`, it copies any declared artifact digest, derives the required URL when no digest is present, and computes SHA-256 digests for explicitly selected extension values. `subjectSource.includeUrl: 'when-available'` also includes the URL for URL entries with a digest; the default is `'when-required'`.
- The Policy URLs extension has an exported `extensionKeys.policyUrls` constant, a `PolicyUrls` type, and a `policyUrlsSchema` Zod schema.
- `assertValidCatalog()` now requires the complete catalog to be valid JCS input, whether signed or unsigned.

The SDK now targets [AI Catalog v0.9 (v1.0 release candidate)](https://github.com/Agent-Card/ai-catalog/blob/08692c41e6760d8e57279c98315079c6b4c369d6/specification/ai-catalog.md), including catalog-operator attribution, digest and URL artifact bindings, entry extension digest verification, and whole-catalog JCS input requirements.

## 0.2.0

- The full SDK is now available in Node.js and browsers through the same `ai-catalog-sdk` import. Replace imports from `ai-catalog-sdk/node` with `ai-catalog-sdk`.
- Verification now requires native `CryptoKey` values. Node.js `KeyObject` values are no longer accepted.
- `createDigest()` and `checkDigest()` now return promises. Await their results.
- Discovery now supports `{ strategy: 'well-known' }` to request only the input origin's `/.well-known/ai-catalog.json`.
- The SDK now provides opt-in public-access header checks for discovery, catalog loading, and DID resolution through `configure({ requirePublicAccessHeaders: true })`. See [Configure portable network access](README.md#configure-portable-network-access).

This release continues to target [AI Catalog v0.9 (v1.0 release candidate)](https://github.com/Agent-Card/ai-catalog/blob/19208af2f8adbc0a6457e3ff36ce691a304fbd97/specification/ai-catalog.md).

## 0.1.0

Initial public SDK release for [AI Catalog v0.9 (v1.0 release candidate)](https://github.com/Agent-Card/ai-catalog/blob/19208af2f8adbc0a6457e3ff36ce691a304fbd97/specification/ai-catalog.md). See the [README](README.md) for usage and supported APIs.
