import { compareBig, compareText } from '../contracts.mjs';
import { parseExternalPackage, verifyExternalPackage } from './package.mjs';

export const EXTERNAL_COMPARE_FORMAT = 'venue-external-compare/1';

function asPackage(value) {
  if (typeof value === 'string' || Buffer.isBuffer(value)) return parseExternalPackage(value);
  return value;
}

function signedDelta(before, after) {
  return (BigInt(after) - BigInt(before)).toString();
}

function conclusion(frame) {
  return {
    publicFrameId: frame.publicFrameId,
    verdict: frame.verdict,
    status: frame.status,
    durationNs: frame.durationNs,
    budgetNs: frame.budgetNs,
    idleNs: frame.idleNs,
    unknownNs: frame.unknownNs,
    withheldSymbolNs: frame.withheldSymbolNs ?? '0'
  };
}

function symbolRows(baseFrame, candidateFrame) {
  const previous = new Map(baseFrame.symbols.map(symbol => [symbol.publicSymbolId, symbol]));
  const current = new Map(candidateFrame.symbols.map(symbol => [symbol.publicSymbolId, symbol]));
  const ids = new Set([...previous.keys(), ...current.keys()]);
  const observed = [];
  const unverifiable = [];
  for (const id of ids) {
    const left = previous.get(id);
    const right = current.get(id);
    if (left !== undefined && right !== undefined) {
      observed.push({
        publicSymbolId: id,
        disposition: 'observed',
        baselineNs: left.ns,
        candidateNs: right.ns,
        deltaNs: signedDelta(left.ns, right.ns)
      });
    } else {
      unverifiable.push({
        publicSymbolId: id,
        disposition: 'unverifiable',
        reason: 'symbol-not-disclosed',
        side: left !== undefined ? 'baseline' : 'candidate',
        baselineNs: left?.ns ?? null,
        candidateNs: right?.ns ?? null,
        deltaNs: null
      });
    }
  }
  observed.sort((a, b) =>
    compareBig(BigInt(b.deltaNs), BigInt(a.deltaNs)) || compareText(a.publicSymbolId, b.publicSymbolId));
  unverifiable.sort((a, b) => compareText(a.publicSymbolId, b.publicSymbolId));
  return [...observed, ...unverifiable];
}

function matchedFrameRow(id, baseFrame, candidateFrame) {
  const evidence = baseFrame.status !== 'closed' || candidateFrame.status !== 'closed' ? 'incomplete'
    : (baseFrame.unknownNs !== '0' || candidateFrame.unknownNs !== '0') ? 'partial'
      : 'complete';
  const symbolCoverage = (baseFrame.withheldSymbolNs ?? '0') === '0' &&
    (candidateFrame.withheldSymbolNs ?? '0') === '0' ? 'full' : 'policy-partial';
  const budgetChanged = baseFrame.budgetNs !== candidateFrame.budgetNs;
  let disposition = 'comparable';
  if (evidence === 'incomplete') disposition = 'incomplete';
  else if (budgetChanged) disposition = 'budget-changed';
  else if (evidence === 'partial') disposition = 'partial-evidence';
  return {
    publicFrameId: id,
    disposition,
    evidence,
    symbolCoverage,
    budgetChanged,
    baseline: conclusion(baseFrame),
    candidate: conclusion(candidateFrame),
    durationDeltaNs: signedDelta(baseFrame.durationNs, candidateFrame.durationNs),
    idleDeltaNs: signedDelta(baseFrame.idleNs, candidateFrame.idleNs),
    unknownDeltaNs: signedDelta(baseFrame.unknownNs, candidateFrame.unknownNs),
    withheldSymbolDeltaNs: signedDelta(
      baseFrame.withheldSymbolNs ?? '0', candidateFrame.withheldSymbolNs ?? '0'),
    symbols: symbolRows(baseFrame, candidateFrame)
  };
}

function missingFrameRow(id, present, side) {
  const frame = side === 'baseline' ? present : present;
  return {
    publicFrameId: id,
    disposition: 'unverifiable',
    reason: 'frame-not-disclosed',
    presentIn: side,
    baseline: side === 'baseline' ? conclusion(frame) : null,
    candidate: side === 'candidate' ? conclusion(frame) : null,
    durationDeltaNs: null,
    idleDeltaNs: null,
    unknownDeltaNs: null,
    withheldSymbolDeltaNs: null,
    symbols: []
  };
}

function crossScopeRow(id, present, side) {
  return {
    publicFrameId: id,
    disposition: 'unverifiable',
    reason: 'cross-scope',
    presentIn: side,
    baseline: side === 'baseline' ? conclusion(present) : null,
    candidate: side === 'candidate' ? conclusion(present) : null,
    durationDeltaNs: null,
    idleDeltaNs: null,
    unknownDeltaNs: null,
    withheldSymbolDeltaNs: null,
    symbols: []
  };
}

function packageSummary(pkg) {
  return {
    grantId: pkg.grantId,
    credentialId: pkg.credentialId,
    scopeLabel: pkg.scope.label ?? null,
    frameCount: pkg.disclosure.frames.length,
    symbolCount: pkg.scope.symbols.length
  };
}

/**
 * Restricted comparison of two external packages.
 *
 * Within one grant scope, public handles are stable and frames/symbols are
 * matched by those handles. Every matched frame yields an observed duration
 * delta; symbol pairs disclosed on both sides yield observed symbol deltas.
 * Handles disclosed on only one side (a partial new package) are reported as
 * `unverifiable` with `frame-not-disclosed` / `symbol-not-disclosed`, never as
 * added/missing/equal. Packages from different grant scopes are never matched:
 * every union handle is reported `unverifiable` / `cross-scope`.
 *
 * `credentials` may be null (structural view), one credential used for both
 * packages, or `[credentialForFirst, credentialForSecond]`.
 */
export function compareExternalPackages(first, second, credentials = null) {
  const baseline = asPackage(first);
  const candidate = asPackage(second);

  let authenticated = false;
  if (credentials !== null && credentials !== undefined) {
    const [credentialBaseline, credentialCandidate] = Array.isArray(credentials)
      ? credentials : [credentials, credentials];
    if (credentialBaseline !== null && credentialBaseline !== undefined) {
      verifyExternalPackage(baseline, credentialBaseline);
    }
    if (credentialCandidate !== null && credentialCandidate !== undefined) {
      verifyExternalPackage(candidate, credentialCandidate);
    }
    authenticated = true;
  }

  const sameGrant = baseline.grantId === candidate.grantId;
  const baselineFrames = new Map(baseline.disclosure.frames.map(frame => [frame.publicFrameId, frame]));
  const candidateFrames = new Map(candidate.disclosure.frames.map(frame => [frame.publicFrameId, frame]));

  const rows = [];
  let framesMatched = 0;
  let framesUnverifiable = 0;
  let symbolsObserved = 0;
  let symbolsUnverifiable = 0;

  if (!sameGrant) {
    const seen = new Set();
    for (const frame of baseline.disclosure.frames) {
      rows.push(crossScopeRow(frame.publicFrameId, frame, 'baseline'));
      seen.add(frame.publicFrameId);
      framesUnverifiable++;
    }
    for (const frame of candidate.disclosure.frames) {
      if (seen.has(frame.publicFrameId)) continue;
      rows.push(crossScopeRow(frame.publicFrameId, frame, 'candidate'));
      framesUnverifiable++;
    }
  } else {
    for (const frame of baseline.disclosure.frames) {
      const other = candidateFrames.get(frame.publicFrameId);
      if (other === undefined) {
        rows.push(missingFrameRow(frame.publicFrameId, frame, 'baseline'));
        framesUnverifiable++;
        continue;
      }
      const row = matchedFrameRow(frame.publicFrameId, frame, other);
      rows.push(row);
      framesMatched++;
      for (const symbol of row.symbols) {
        if (symbol.disposition === 'observed') symbolsObserved++;
        else symbolsUnverifiable++;
      }
    }
    for (const frame of candidate.disclosure.frames) {
      if (baselineFrames.has(frame.publicFrameId)) continue;
      rows.push(missingFrameRow(frame.publicFrameId, frame, 'candidate'));
      framesUnverifiable++;
    }
  }

  return {
    format: EXTERNAL_COMPARE_FORMAT,
    scope: {
      sameGrant,
      grantId: baseline.grantId,
      candidateGrantId: candidate.grantId,
      authenticated
    },
    baseline: packageSummary(baseline),
    candidate: packageSummary(candidate),
    counts: {
      framesBaseline: baseline.disclosure.frames.length,
      framesCandidate: candidate.disclosure.frames.length,
      framesMatched,
      durationDeltasObserved: framesMatched,
      framesUnverifiable,
      symbolsObserved,
      symbolsUnverifiable
    },
    frames: rows
  };
}
