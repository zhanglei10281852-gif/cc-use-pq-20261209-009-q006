import { randomUUID } from 'node:crypto';
import { link, open, unlink } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import {
  canonicalJson, decimal, digest, EvidenceError, expect, fields, MAX_REPORT_BYTES,
  parseJson, readBounded, sha256
} from '../contracts.mjs';
import { decideFrame } from '../replay/frame.mjs';
import { readBundle } from '../evidence/bundle.mjs';
import {
  checkTag, publicFrameId, publicSymbolId, tagFor, EXTERNAL_FORMAT
} from './crypto.mjs';
import {
  credentialSecret, frameGranted, loadGrant, parseCredential, parseGrant, symbolGranted
} from './grant.mjs';

export const EXTERNAL_DISCLOSURE_FORMAT = 'venue-external-disclosure/1';
export const MAX_EXTERNAL_BYTES = 8 * 1024 * 1024;
const PUBLIC_FRAME_RE = /^vf_[0-9a-f]{32}$/;
const PUBLIC_SYMBOL_RE = /^vs_[0-9a-f]{32}$/;
const VERDICTS = new Set(['within-budget', 'attributed', 'uncertain', 'incomplete']);
const STATUSES = new Set(['closed', 'superseded', 'truncated', 'open-at-eof']);
const UNKNOWN_REASONS = new Set(['unmapped', 'no-symbol', 'stack-untrusted', 'capture-gap']);

/**
 * Project one verified internal report onto the granted disclosure scope.
 * The result contains only scope-scoped pseudonymous handles and relative
 * timing conclusions: no addresses, ranges, build identifiers, component
 * names (unless explicitly released via policy), manifest ids or run ids.
 *
 * The construction is deterministic: identical report and grant always yield
 * identical handles and authentication tag.
 */
export function buildExternalPackage(report, grant) {
  expect(report !== null && typeof report === 'object' && Array.isArray(report.frames),
    'INVALID_SCHEMA', 'external export requires a verified evidence report');
  expect(grant !== null && typeof grant === 'object' && grant.format === 'venue-grant/1',
    'INVALID_GRANT', 'external export requires a venue grant');
  if (grant.scenario !== undefined) {
    expect(report.scenario === grant.scenario, 'GRANT_SCOPE',
      'grant is bound to scenario ' + grant.scenario + ' but the report is ' + report.scenario);
  }
  if (grant.profile !== undefined) {
    expect(report.profile === grant.profile, 'GRANT_SCOPE',
      'grant is bound to profile ' + grant.profile + ' but the report is ' + report.profile);
  }
  const secret = credentialSecret(grant);
  const frameHandles = [];
  const symbolHandles = new Set();
  const disclosureFrames = [];

  for (const frame of report.frames) {
    if (!frameGranted(grant, frame)) continue;
    const frameId = publicFrameId(secret, grant.grantId, frame.pid, frame.thread, frame.id);
    frameHandles.push(frameId);
    const symbols = [];
    let withheldSymbolNs = 0n;
    for (const symbol of frame.symbols) {
      if (!symbolGranted(grant, symbol.key)) {
        withheldSymbolNs += BigInt(symbol.ns);
        continue;
      }
      const symbolId = publicSymbolId(secret, grant.grantId, symbol.key);
      symbolHandles.add(symbolId);
      symbols.push({
        publicSymbolId: symbolId,
        ns: symbol.ns,
        routineName: grant.policy.revealNames ? symbol.name : null,
        componentName: grant.policy.revealNames ? symbol.image : null
      });
    }
    disclosureFrames.push({
      publicFrameId: frameId,
      verdict: frame.verdict,
      status: frame.status,
      durationNs: frame.durationNs,
      budgetNs: frame.budgetNs,
      idleNs: frame.idleNs,
      unknownNs: frame.unknownNs,
      withheldSymbolNs: withheldSymbolNs.toString(),
      unknownByReason: frame.unknownByReason.map(row => ({ reason: row.reason, ns: row.ns })),
      symbols
    });
  }

  const signed = {
    format: EXTERNAL_FORMAT,
    grantId: grant.grantId,
    credentialId: grant.credentialId ?? null,
    scope: {
      grantId: grant.grantId,
      label: grant.label ?? null,
      frames: frameHandles,
      symbols: [...symbolHandles].sort()
    },
    disclosure: {
      format: EXTERNAL_DISCLOSURE_FORMAT,
      frames: disclosureFrames
    }
  };
  return {
    ...signed,
    authentication: { algorithm: 'HMAC-SHA256', tag: tagFor(secret, canonicalJson(signed)) }
  };
}

/** The signed body is the package without its authentication envelope. */
export function signedBody(pkg) {
  const { authentication, ...body } = pkg;
  return body;
}

export function packageFingerprint(pkg) {
  return sha256(canonicalJson(signedBody(pkg)));
}

function verifyPublicSymbol(symbol) {
  fields(symbol, ['publicSymbolId', 'ns', 'routineName', 'componentName'], 'external symbol');
  expect(PUBLIC_SYMBOL_RE.test(symbol.publicSymbolId), 'EXTERNAL_SCHEMA', 'bad public symbol identifier');
  decimal(symbol.ns, 'external symbol duration', 1n);
  expect(symbol.routineName === null || (typeof symbol.routineName === 'string' &&
    symbol.routineName.length > 0 && symbol.routineName.length <= 240),
  'EXTERNAL_SCHEMA', 'external routine label is invalid');
  expect(symbol.componentName === null || (typeof symbol.componentName === 'string' &&
    symbol.componentName.length > 0 && symbol.componentName.length <= 128),
  'EXTERNAL_SCHEMA', 'external component label is invalid');
}

function verifyDisclosureFrame(row) {
  fields(row, [
    'publicFrameId', 'verdict', 'status', 'durationNs', 'budgetNs', 'idleNs',
    'unknownNs', 'withheldSymbolNs', 'unknownByReason', 'symbols'
  ], 'external frame');
  expect(PUBLIC_FRAME_RE.test(row.publicFrameId), 'EXTERNAL_SCHEMA', 'bad public frame identifier');
  expect(VERDICTS.has(row.verdict), 'EXTERNAL_SCHEMA', 'unsupported external verdict');
  expect(STATUSES.has(row.status), 'EXTERNAL_SCHEMA', 'unsupported external frame status');
  const duration = decimal(row.durationNs, 'frame duration');
  const budget = decimal(row.budgetNs, 'frame budget', 1n);
  const idle = decimal(row.idleNs, 'idle duration');
  const unknown = decimal(row.unknownNs, 'unknown duration');
  const withheld = decimal(row.withheldSymbolNs, 'withheld symbol duration');
  let known = 0n;
  let previousNs = null;
  const symbolIds = new Set();
  for (const symbol of row.symbols) {
    verifyPublicSymbol(symbol);
    expect(!symbolIds.has(symbol.publicSymbolId), 'EXTERNAL_SCHEMA', 'duplicate public symbol');
    symbolIds.add(symbol.publicSymbolId);
    const ns = decimal(symbol.ns, 'symbol duration', 1n);
    expect(previousNs === null || previousNs >= ns,
      'EXTERNAL_SCHEMA', 'external symbols are outside attribution order');
    previousNs = ns;
    known += ns;
  }
  let unknownTotal = 0n;
  let priorReason = '';
  for (const bucket of row.unknownByReason) {
    fields(bucket, ['reason', 'ns'], 'external unknown bucket');
    expect(UNKNOWN_REASONS.has(bucket.reason) && bucket.reason > priorReason,
      'EXTERNAL_SCHEMA', 'invalid or repeated unknown reason');
    priorReason = bucket.reason;
    unknownTotal += decimal(bucket.ns, 'unknown reason duration', 1n);
  }
  expect(unknown === unknownTotal && known + withheld + unknown + idle === duration,
    'EXTERNAL_SCHEMA', 'external frame time buckets do not account for the duration');
  // When every attributed symbol is disclosed the verdict is independently
  // re-derivable. With policy-withheld symbol time the signed venue verdict is
  // accepted on the authenticated package; the withheld aggregate still closes.
  if (withheld === 0n) {
    const verdict = decideFrame(duration, budget, idle, unknown,
      row.symbols.map(symbol => ({ ns: BigInt(symbol.ns) })), row.status);
    expect(row.verdict === verdict, 'EXTERNAL_SCOPE',
      'disclosed verdict disagrees with the disclosed timing evidence');
  }
  return { symbolIds };
}

/** Strict structural parse of an external package (authentication not checked). */
export function parseExternalPackage(bytes) {
  const pkg = parseJson(bytes, 'external package');
  fields(pkg, ['format', 'grantId', 'credentialId', 'scope', 'disclosure', 'authentication'],
    'external package');
  expect(pkg.format === EXTERNAL_FORMAT, 'INVALID_SCHEMA', 'unsupported external package format');
  expect(/^grnt_[0-9a-f]{16,64}$/.test(pkg.grantId), 'EXTERNAL_SCHEMA', 'bad grant identifier');
  expect(pkg.credentialId === null || /^cred_[0-9a-f]{8,32}$/.test(pkg.credentialId),
    'EXTERNAL_SCHEMA', 'bad credential identifier');
  fields(pkg.authentication, ['algorithm', 'tag'], 'external authentication');
  expect(pkg.authentication.algorithm === 'HMAC-SHA256', 'EXTERNAL_SCHEMA',
    'unsupported authentication algorithm');
  digest(pkg.authentication.tag, 'authentication tag');

  const scope = pkg.scope;
  fields(scope, ['grantId', 'label', 'frames', 'symbols'], 'external scope');
  expect(scope.grantId === pkg.grantId, 'EXTERNAL_SCHEMA', 'scope grant id disagrees with envelope');
  expect(scope.label === undefined || scope.label === null || typeof scope.label === 'string',
    'EXTERNAL_SCHEMA', 'scope label must be a string');
  expect(Array.isArray(scope.frames) && scope.frames.every(id => PUBLIC_FRAME_RE.test(id)),
    'EXTERNAL_SCHEMA', 'scope frames must be public frame handles');
  expect(Array.isArray(scope.symbols) && scope.symbols.every(id => PUBLIC_SYMBOL_RE.test(id)),
    'EXTERNAL_SCHEMA', 'scope symbols must be public symbol handles');
  expect(new Set(scope.frames).size === scope.frames.length, 'EXTERNAL_SCHEMA', 'duplicate scope frame');
  expect(new Set(scope.symbols).size === scope.symbols.length, 'EXTERNAL_SCHEMA', 'duplicate scope symbol');

  const disclosure = pkg.disclosure;
  fields(disclosure, ['format', 'frames'], 'external disclosure');
  expect(disclosure.format === EXTERNAL_DISCLOSURE_FORMAT, 'EXTERNAL_SCHEMA',
    'unsupported disclosure format');
  const frameIds = [];
  const symbolIds = new Set();
  for (const row of disclosure.frames) {
    const { symbolIds: ids } = verifyDisclosureFrame(row);
    frameIds.push(row.publicFrameId);
    for (const id of ids) symbolIds.add(id);
  }
  expect(new Set(frameIds).size === frameIds.length, 'EXTERNAL_SCHEMA', 'duplicate disclosed frame');
  expect(canonicalJson([...frameIds].sort()) === canonicalJson([...scope.frames].sort()),
    'EXTERNAL_SCOPE', 'granted frame handles do not match disclosed conclusions');
  expect(canonicalJson([...symbolIds].sort()) === canonicalJson([...scope.symbols].sort()),
    'EXTERNAL_SCOPE', 'granted symbol handles do not match disclosed symbol testimony');
  return pkg;
}

export async function readExternalPackage(path) {
  return parseExternalPackage(await readBounded(path, MAX_EXTERNAL_BYTES));
}

/**
 * Offline verification: authenticate the package with the pre-held credential
 * and re-check every disclosed conclusion against its own timing accounting.
 * No capture, manifest or network access is involved.
 */
export function verifyExternalPackage(pkg, credential) {
  const isBytes = typeof pkg === 'string' || Buffer.isBuffer(pkg);
  const parsed = isBytes ? parseExternalPackage(pkg) : pkg;
  expect(parsed !== null && typeof parsed === 'object' && parsed.format === EXTERNAL_FORMAT,
    'EXTERNAL_SCHEMA', 'not an external package');
  const secret = credentialSecret(credential);
  checkTag(secret, canonicalJson(signedBody(parsed)), parsed.authentication.tag);
  // Bind the presented credential record to the scope label carried by the
  // package when both sides expose one (the secret tag is the real boundary).
  const presentedCredentialId = typeof credential === 'object' && credential !== null &&
    typeof credential.credentialId === 'string' ? credential.credentialId : null;
  if (presentedCredentialId !== null && parsed.credentialId !== null &&
    presentedCredentialId !== parsed.credentialId) {
    throw new EvidenceError('EXTERNAL_AUTH_FAILED',
      'the presented credential belongs to a different authorization scope');
  }
  if (!isBytes) {
    // Validate object inputs with the same strict checks as file bytes.
    parseExternalPackage(Buffer.from(JSON.stringify(parsed)));
  }
  return {
    format: 'venue-external-verify/1',
    status: 'verified',
    grantId: parsed.grantId,
    credentialId: parsed.credentialId,
    scopeLabel: parsed.scope.label ?? null,
    frameCount: parsed.disclosure.frames.length,
    symbolCount: parsed.scope.symbols.length,
    packageFingerprint: packageFingerprint(parsed)
  };
}

export async function verifyExternalFiles(packagePath, credentialPath) {
  const [pkgBytes, credentialBytes] = await Promise.all([
    readBounded(packagePath, MAX_EXTERNAL_BYTES),
    readBounded(credentialPath, MAX_EXTERNAL_BYTES)
  ]);
  const pkg = parseExternalPackage(pkgBytes);
  const credential = parseCredential(credentialBytes);
  return verifyExternalPackage(pkg, credential);
}

async function writeSynced(path, data) {
  const file = await open(path, 'wx', 0o600);
  try {
    await file.writeFile(data);
    await file.sync();
  } finally {
    await file.close();
  }
}

async function syncParent(directory) {
  if (process.platform === 'win32') return;
  const file = await open(directory, 'r');
  try {
    await file.sync();
  } finally {
    await file.close();
  }
}

/** Atomically publish an external package, preserving unchanged/conflict semantics. */
export async function publishExternalPackage(path, pkg) {
  const data = Buffer.from(JSON.stringify(pkg, null, 2) + '\n');
  expect(data.length <= MAX_REPORT_BYTES, 'FILE_LIMIT', 'encoded external package exceeds byte limit');
  const parent = dirname(path);
  const staged = join(parent, '.' + basename(path) + '.' + randomUUID() + '.tmp');
  let created = false;
  try {
    await writeSynced(staged, data);
    created = true;
    try {
      await link(staged, path);
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const previous = await readExternalPackage(path);
      expect(packageFingerprint(previous) === packageFingerprint(pkg),
        'EXTERNAL_EXISTS', 'destination already contains a different external package');
      await syncParent(parent);
      return { path, state: 'unchanged', packageFingerprint: packageFingerprint(pkg), grantId: pkg.grantId };
    }
    await syncParent(parent);
    return { path, state: 'saved', packageFingerprint: packageFingerprint(pkg), grantId: pkg.grantId };
  } finally {
    if (created) await unlink(staged);
  }
}

/** Venue-side export trigger: internal sealed bundle + venue grant -> package. */
export async function exportExternalFiles(bundlePath, grantPath, outPath) {
  const [bundle, grantBytes] = await Promise.all([
    readBundle(bundlePath),
    readBounded(grantPath, MAX_GRANT_BYTES)
  ]);
  const grant = parseGrant(grantBytes);
  const pkg = buildExternalPackage(bundle.report, grant);
  if (outPath === undefined) return pkg;
  return publishExternalPackage(outPath, pkg);
}

const MAX_GRANT_BYTES = 1024 * 1024;

export { loadGrant };
