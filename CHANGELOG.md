# Changelog

## 0.2.0

- The full SDK is now available in Node.js and browsers through the same `ai-catalog-sdk` import. Replace imports from `ai-catalog-sdk/node` with `ai-catalog-sdk`.
- Verification now requires native `CryptoKey` values. Node.js `KeyObject` values are no longer accepted.
- `createDigest()` and `checkDigest()` now return promises. Await their results.
- Discovery now supports `{ strategy: 'well-known' }` to request only the input origin's `/.well-known/ai-catalog.json`.
- The SDK now provides opt-in public-access header checks for discovery, catalog loading, and DID resolution through `configure({ requirePublicAccessHeaders: true })`. See [Configure portable network access](README.md#configure-portable-network-access).

This release continues to target [AI Catalog v0.9 (v1.0 release candidate)](https://github.com/Agent-Card/ai-catalog/blob/19208af2f8adbc0a6457e3ff36ce691a304fbd97/specification/ai-catalog.md).

## 0.1.0

Initial public SDK release for [AI Catalog v0.9 (v1.0 release candidate)](https://github.com/Agent-Card/ai-catalog/blob/19208af2f8adbc0a6457e3ff36ce691a304fbd97/specification/ai-catalog.md). See the [README](README.md) for usage and supported APIs.
