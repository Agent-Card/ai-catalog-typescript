/**
 * Metadata identifying the exact upstream AI Catalog specification snapshot
 * interpreted by this SDK.
 *
 * The SDK-maintained JSON Schema copies this metadata under
 * `x-ai-catalog-specification`.
 */
export const implementedSpecRevision = {
  /** Catalog specification version represented by this snapshot. */
  specVersion: '0.9',

  /** Status of the upstream specification at this snapshot. */
  status: 'release-candidate',

  /** Path to the specification source within the upstream repository. */
  source: 'specification/ai-catalog.md',

  /** Full Git commit identifying the exact upstream source revision. */
  commit: '08692c41e6760d8e57279c98315079c6b4c369d6',
} as const;
