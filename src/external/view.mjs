import { expect } from '../contracts.mjs';
import { verifyExternalPackage } from './package.mjs';

const PUBLIC_VERDICTS = ['within-budget', 'attributed', 'uncertain', 'incomplete'];

/**
 * Receiver-side browsing of an external package. Only public handles and
 * relative timing conclusions are returned. External packages intentionally
 * omit absolute clocks and process/thread coordinates, so only verdict
 * filtering is available; correlation across runs happens through compare.
 * When a credential is supplied the package is authenticated first.
 */
export function selectPublicFrames(pkg, options = {}, credential = undefined) {
  if (credential !== undefined) {
    verifyExternalPackage(pkg, credential);
  }
  const verdict = options.verdict ?? null;
  expect(verdict === null || PUBLIC_VERDICTS.includes(verdict),
    'INVALID_FILTER', 'unknown frame verdict');
  expect(options.from === undefined && options.to === undefined &&
    options.pid === undefined && options.thread === undefined,
    'INVALID_FILTER', 'external packages expose relative conclusions and public handles; ' +
      'time-window and process/thread filters belong to the venue-internal show command');

  const frames = pkg.disclosure.frames
    .filter(frame => verdict === null || frame.verdict === verdict)
    .map(frame => ({
      publicFrameId: frame.publicFrameId,
      verdict: frame.verdict,
      status: frame.status,
      durationNs: frame.durationNs,
      budgetNs: frame.budgetNs,
      idleNs: frame.idleNs,
      unknownNs: frame.unknownNs,
      withheldSymbolNs: frame.withheldSymbolNs ?? '0',
      unknownByReason: frame.unknownByReason,
      symbols: frame.symbols
    }));

  return {
    format: 'venue-external-show/1',
    grantId: pkg.grantId,
    scopeLabel: pkg.scope.label ?? null,
    authenticated: credential !== undefined,
    count: frames.length,
    frames
  };
}
