import type { TrustManifestEvaluation } from './verification.js';

type PassingEvaluation = Extract<TrustManifestEvaluation, { status: 'passed' }>;

type ExtensionEndorsementPredicate<Evaluation extends TrustManifestEvaluation> = {
  (evaluation: Evaluation, ...args: unknown[]): boolean;
  (
    evaluation: Evaluation,
    index: number,
    array: readonly Evaluation[],
  ): evaluation is Evaluation & PassingEvaluation;
};

/**
 * Creates a predicate selecting passing manifest results with a matching digest
 * for the exact entry extension key.
 *
 * Pass directly to `report.manifests.filter()` or `.find()` for narrowed results
 * exposing the manifest and its publisher classification. Standalone calls
 * return a boolean. This reads existing results without performing verification.
 */
export function endorsesExtension<Evaluation extends TrustManifestEvaluation>(
  key: string,
): ExtensionEndorsementPredicate<Evaluation> {
  // A false extension predicate can still describe a passing manifest. Keep
  // ordinary calls boolean; array callbacks narrow only the selected results.
  return (evaluation: Evaluation): evaluation is Evaluation & PassingEvaluation =>
    evaluation.status === 'passed' &&
    evaluation.extensionChecks[key]?.status === 'match';
}
