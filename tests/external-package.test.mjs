import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { analyzeCapture } from '../src/analyze.mjs';
import {
  begin, end, enter, input, leave, map, report, simpleFrame
} from './support.mjs';
import {
  buildExternalPackage, publishExternalPackage, verifyExternalPackage
} from '../src/external/package.mjs';
import {
  mintCredentialRecord, mintGrantRecord, parseGrant
} from '../src/external/grant.mjs';
import { compareExternalPackages } from '../src/external/compare.mjs';
import { selectPublicFrames } from '../src/external/view.mjs';
import { explainExternalPackage } from '../src/external/explain.mjs';
import { publicFrameId, publicSymbolId } from '../src/external/crypto.mjs';

const CLI = new URL('../bin/venue-trace.mjs', import.meta.url).pathname;

function cli(...args) {
  return JSON.parse(execFileSync(process.execPath, [CLI, ...args], { encoding: 'utf8' }));
}

function cliFailure(...args) {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
  let payload = null;
  try { payload = JSON.parse(result.stderr); } catch { /* non-JSON failure */ }
  return { status: result.status, error: payload?.error ?? null, detail: payload?.detail ?? null };
}

async function temporary(t) {
  const directory = await mkdtemp(join(tmpdir(), 'venue-external-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

/** Build a parsed all-disclosing grant with a fresh credential. */
function fullGrant() {
  const credential = mintCredentialRecord();
  const raw = mintGrantRecord({ credential, all: true, label: 'vendor-review' });
  return { credential, raw, grant: parseGrant(Buffer.from(JSON.stringify(raw))) };
}

const SENSITIVE_STANDARD = [
  'player-a', 'player-b',
  'a'.repeat(64), 'b'.repeat(64),
  'a'.repeat(64) + ':10', 'b'.repeat(64) + ':10'
];

function assertNoLeakedTokens(value, tokens) {
  const text = JSON.stringify(value);
  for (const token of tokens) {
    assert.ok(!text.includes(token), 'external output leaked internal token: ' + token.slice(0, 24));
  }
  // No absolute-address style hex or internal coordinate keys may appear.
  assert.ok(!text.includes('0x'), 'external output contains an absolute address encoding');
  const forbiddenKeys = ['base', 'extent', 'address', 'offset', 'buildId', 'image', 'key',
    'run', 'pid', 'thread', 'imageId', 'captureSha256', 'manifestSha256',
    'startSequence', 'endSequence', 'startNs', 'endNs'];
  const walk = (node) => {
    if (Array.isArray(node)) return node.forEach(walk);
    if (node !== null && typeof node === 'object') {
      for (const key of Object.keys(node)) {
        assert.ok(!forbiddenKeys.includes(key), 'external output exposes internal key: ' + key);
        walk(node[key]);
      }
    }
  };
  walk(value);
}

test('CLI export -> offline verify -> restricted compare matches stable public handles with real deltas', async t => {
  const directory = await temporary(t);
  const baseFixture = input(simpleFrame(13));
  const slowFixture = input(simpleFrame(25, { base: 0x2000 }), 2n);
  const baseCapture = join(directory, 'base.vtr');
  const baseManifest = join(directory, 'base.json');
  const slowCapture = join(directory, 'slow.vtr');
  const slowManifest = join(directory, 'slow.json');
  await Promise.all([
    writeFile(baseCapture, baseFixture.capture), writeFile(baseManifest, baseFixture.manifest),
    writeFile(slowCapture, slowFixture.capture), writeFile(slowManifest, slowFixture.manifest)
  ]);
  const baseBundle = join(directory, 'base.bundle.json');
  const slowBundle = join(directory, 'slow.bundle.json');
  assert.equal(cli('analyze', baseCapture, baseManifest, '--out', baseBundle).state, 'saved');
  assert.equal(cli('analyze', slowCapture, slowManifest, '--out', slowBundle).state, 'saved');

  const credentialPath = join(directory, 'vendor.cred.json');
  const credential = cli('mint-credential', credentialPath);
  assert.equal(credential.format, 'venue-credential/1');
  const grantPath = join(directory, 'grant.json');
  const grantRaw = cli('mint-grant', grantPath, '--credential', credentialPath,
    '--label', 'acme-review', '--all');
  assert.equal(grantRaw.format, 'venue-grant/1');
  const grant = parseGrant(Buffer.from(JSON.stringify(grantRaw)));

  const basePackagePath = join(directory, 'base.ext.json');
  const slowPackagePath = join(directory, 'slow.ext.json');
  const exportedBase = cli('export', baseBundle, grantPath, '--out', basePackagePath);
  const exportedSlow = cli('export', slowBundle, grantPath, '--out', slowPackagePath);
  assert.equal(exportedBase.state, 'saved');
  assert.equal(exportedSlow.state, 'saved');
  assert.notEqual(exportedBase.packageFingerprint, exportedSlow.packageFingerprint);

  // Both the generic verify verb and the explicit alias authenticate offline.
  const verified = cli('verify', basePackagePath, credentialPath);
  assert.equal(verified.status, 'verified');
  assert.equal(verified.grantId, grant.grantId);
  assert.equal(verified.frameCount, 1);
  assert.equal(verified.symbolCount, 1);
  const verifiedAlias = cli('verify-external', slowPackagePath, credentialPath);
  assert.equal(verifiedAlias.status, 'verified');

  const comparison = cli('compare', basePackagePath, slowPackagePath, credentialPath);
  assert.equal(comparison.format, 'venue-external-compare/1');
  assert.equal(comparison.scope.sameGrant, true);
  assert.equal(comparison.scope.authenticated, true);
  assert.deepEqual(comparison.counts, {
    framesBaseline: 1, framesCandidate: 1, framesMatched: 1,
    durationDeltasObserved: 1, framesUnverifiable: 0,
    symbolsObserved: 1, symbolsUnverifiable: 0
  });
  const row = comparison.frames[0];
  assert.equal(row.disposition, 'comparable');
  assert.equal(row.evidence, 'complete');
  assert.equal(row.symbolCoverage, 'full');
  assert.equal(row.durationDeltaNs, '12');
  assert.equal(row.baseline.durationNs, '13');
  assert.equal(row.candidate.durationNs, '25');
  assert.equal(row.symbols[0].disposition, 'observed');
  assert.equal(row.symbols[0].deltaNs, '12');
  assert.equal(row.symbols[0].baselineNs, '11');
  assert.equal(row.symbols[0].candidateNs, '23');

  // Public handles are deterministic within the grant and identical across runs.
  const expectedFrame = publicFrameId(credential.secret, grant.grantId, 1, 1, '1');
  const expectedSymbol = publicSymbolId(credential.secret, grant.grantId,
    'a'.repeat(64) + ':10');
  assert.equal(row.publicFrameId, expectedFrame);
  assert.equal(row.symbols[0].publicSymbolId, expectedSymbol);
  assert.equal(cli('show', basePackagePath, '--verdict', 'attributed',
    '--credential', credentialPath).frames[0].publicFrameId, expectedFrame);

  // Receiver-visible artifacts and output carry no venue-internal identifiers.
  const baseText = await readFile(basePackagePath, 'utf8');
  for (const token of SENSITIVE_STANDARD) assert.ok(!baseText.includes(token), 'package leaks ' + token);
  assertNoLeakedTokens(verified, SENSITIVE_STANDARD);
  assertNoLeakedTokens(comparison, SENSITIVE_STANDARD);
  const shown = cli('show', basePackagePath, '--credential', credentialPath);
  assertNoLeakedTokens(shown, SENSITIVE_STANDARD);
});

test('repeated export and verification under the same grant are byte- and result-deterministic', async t => {
  const directory = await temporary(t);
  const { credential, raw, grant } = fullGrant();
  const fixture = input(simpleFrame(21));
  const analyzed = analyzeCapture(fixture.capture, fixture.manifest);

  const first = buildExternalPackage(analyzed, grant);
  const second = buildExternalPackage(analyzed, grant);
  assert.deepEqual(first, second);

  const pathA = join(directory, 'a.json');
  const pathB = join(directory, 'b.json');
  await publishExternalPackage(pathA, first);
  const republish = await publishExternalPackage(pathA, second);
  assert.equal(republish.state, 'unchanged');
  await publishExternalPackage(pathB, second);
  assert.equal(await readFile(pathA, 'utf8'), await readFile(pathB, 'utf8'));

  const v1 = verifyExternalPackage(first, credential);
  const v2 = verifyExternalPackage(second, credential);
  assert.deepEqual(v1, v2);

  // Different evidence at the same destination is a conflict, not an overwrite.
  const other = buildExternalPackage(report(simpleFrame(40), 9n), grant);
  await assert.rejects(publishExternalPackage(pathA, other), { code: 'EXTERNAL_EXISTS' });
  assert.equal((await readFile(pathA, 'utf8')).includes('"durationNs": "21"'), true);
  assert.ok(!(await readFile(pathA, 'utf8')).includes('"durationNs": "40"'));

  // The raw grant file itself is accepted as the verification credential.
  const grantPath = join(directory, 'grant.json');
  await writeFile(grantPath, JSON.stringify(raw));
  const packagePath = join(directory, 'pkg.json');
  await writeFile(packagePath, JSON.stringify(first));
  assert.equal(cli('verify', packagePath, grantPath).status, 'verified');
});

test('wrong credential and tampered packages fail offline authentication', async t => {
  const directory = await temporary(t);
  const { credential, grant } = fullGrant();
  const pkg = buildExternalPackage(report(simpleFrame()), grant);
  assert.equal(verifyExternalPackage(pkg, credential).status, 'verified');

  const stranger = mintCredentialRecord();
  assert.throws(() => verifyExternalPackage(pkg, stranger), { code: 'EXTERNAL_AUTH_FAILED' });

  const tamperedDuration = structuredClone(pkg);
  tamperedDuration.disclosure.frames[0].durationNs = '999';
  assert.throws(() => verifyExternalPackage(tamperedDuration, credential),
    { code: 'EXTERNAL_AUTH_FAILED' });

  const tamperedTag = structuredClone(pkg);
  tamperedTag.authentication.tag = '0'.repeat(64);
  assert.throws(() => verifyExternalPackage(tamperedTag, credential),
    { code: 'EXTERNAL_AUTH_FAILED' });

  const packagePath = join(directory, 'pkg.json');
  const credentialPath = join(directory, 'cred.json');
  const wrongPath = join(directory, 'wrong.json');
  await writeFile(packagePath, JSON.stringify(pkg));
  await writeFile(credentialPath, JSON.stringify(credential));
  await writeFile(wrongPath, JSON.stringify(stranger));
  const rejected = cliFailure('verify', packagePath, wrongPath);
  assert.equal(rejected.status, 1);
  assert.equal(rejected.error, 'EXTERNAL_AUTH_FAILED');

  const noCredential = cliFailure('verify', packagePath);
  assert.equal(noCredential.status, 2);
  assert.equal(noCredential.error, 'USAGE');

  const duplicateFlag = cliFailure('show', packagePath, '--verdict', 'attributed', '--verdict', 'uncertain');
  assert.equal(duplicateFlag.status, 2);
  assert.equal(duplicateFlag.error, 'USAGE');
});

test('same-scope partial packages report observed deltas and unverifiable items without equality claims', () => {
  const { credential, grant } = fullGrant();
  const baseline = report(simpleFrame());
  // Sequence hole invalidates the stack/mappings: the frame is uncertain and
  // carries no attributed symbols, only observed unknown time.
  const partial = report([
    map(0),
    begin(1),
    enter(2, 0x1010, { sequence: 6 }),
    end(19, 1, { sequence: 7 })
  ], 2n);
  const basePackage = buildExternalPackage(baseline, grant);
  const partialPackage = buildExternalPackage(partial, grant);
  const comparison = compareExternalPackages(basePackage, partialPackage, credential);

  assert.equal(comparison.scope.sameGrant, true);
  assert.equal(comparison.counts.framesMatched, 1);
  assert.equal(comparison.counts.symbolsObserved, 0);
  assert.equal(comparison.counts.symbolsUnverifiable, 1);
  const row = comparison.frames[0];
  assert.equal(row.disposition, 'partial-evidence');
  assert.equal(row.evidence, 'partial');
  assert.equal(row.durationDeltaNs, '5');       // 18 - 13: genuinely observed
  assert.equal(row.unknownDeltaNs, '18');
  assert.equal(row.symbols.length, 1);
  const symbolRow = row.symbols[0];
  assert.equal(symbolRow.disposition, 'unverifiable');
  assert.equal(symbolRow.reason, 'symbol-not-disclosed');
  assert.equal(symbolRow.side, 'baseline');
  assert.equal(symbolRow.baselineNs, '11');
  assert.equal(symbolRow.candidateNs, null);
  assert.equal(symbolRow.deltaNs, null);
  const expectedId = publicSymbolId(credential.secret, grant.grantId,
    baseline.frames[0].symbols[0].key);
  assert.equal(symbolRow.publicSymbolId, expectedId);
  assert.ok(JSON.stringify(partialPackage).includes(expectedId) === false);

  // A frame present only in the fuller package is "unverifiable", never added/missing.
  const multiFrame = report([
    ...simpleFrame(),
    begin(16, 2), end(20, 2),
    begin(22, 3), end(25, 3),
    begin(27, 4)
  ]);
  const multiPackage = buildExternalPackage(multiFrame, grant);
  const frameComparison = compareExternalPackages(multiPackage, basePackage, credential);
  const oneSided = frameComparison.frames.filter(row => row.reason === 'frame-not-disclosed');
  assert.equal(oneSided.length, 3);
  assert.deepEqual(oneSided.map(row => row.presentIn).sort(), ['baseline', 'baseline', 'baseline']);
  for (const row of oneSided) {
    assert.equal(row.disposition, 'unverifiable');
    assert.equal(row.durationDeltaNs, null);
    assert.equal(row.symbols.length, 0);
  }
  const vocab = new Set(frameComparison.frames.map(row => row.disposition));
  for (const forbidden of ['added', 'missing', 'same', 'unchanged']) {
    assert.ok(!vocab.has(forbidden), 'external compare must not emit ' + forbidden);
  }
  assert.equal(frameComparison.counts.framesMatched, 1);
  assert.equal(frameComparison.counts.framesUnverifiable, 3);
});

test('two authorization scopes give unlinkable public identifiers and cross-scope compare never matches', async t => {
  const directory = await temporary(t);
  const evidence = report(simpleFrame());
  const scopeA = fullGrant();
  const scopeB = fullGrant();
  // Same shared secret but a fresh scope id still diversifies every handle.
  const sameSecretRaw = mintGrantRecord({ credential: scopeA.credential, all: true });
  const sameSecretGrant = parseGrant(Buffer.from(JSON.stringify(sameSecretRaw)));

  const packageA = buildExternalPackage(evidence, scopeA.grant);
  const packageB = buildExternalPackage(evidence, scopeB.grant);
  const packageC = buildExternalPackage(evidence, sameSecretGrant);

  const frameA = packageA.disclosure.frames[0].publicFrameId;
  const frameB = packageB.disclosure.frames[0].publicFrameId;
  const frameC = packageC.disclosure.frames[0].publicFrameId;
  const symbolA = packageA.disclosure.frames[0].symbols[0].publicSymbolId;
  const symbolB = packageB.disclosure.frames[0].symbols[0].publicSymbolId;
  const symbolC = packageC.disclosure.frames[0].symbols[0].publicSymbolId;
  assert.notEqual(frameA, frameB);
  assert.notEqual(frameA, frameC);
  assert.notEqual(symbolA, symbolB);
  assert.notEqual(symbolA, symbolC);

  verifyExternalPackage(packageA, scopeA.credential);
  verifyExternalPackage(packageB, scopeB.credential);
  assert.throws(() => verifyExternalPackage(packageA, scopeB.credential),
    { code: 'EXTERNAL_AUTH_FAILED' });

  const cross = compareExternalPackages(packageA, packageB, [scopeA.credential, scopeB.credential]);
  assert.equal(cross.scope.sameGrant, false);
  assert.equal(cross.scope.authenticated, true);
  assert.equal(cross.counts.framesMatched, 0);
  assert.equal(cross.counts.framesUnverifiable, 2);
  assert.ok(cross.frames.every(row =>
    row.disposition === 'unverifiable' && row.reason === 'cross-scope' &&
    row.durationDeltaNs === null));

  // The on-disk packages share no public identifier token.
  const pathA = join(directory, 'a.ext.json');
  const pathB = join(directory, 'b.ext.json');
  const credA = join(directory, 'cred-a.json');
  const credB = join(directory, 'cred-b.json');
  await writeFile(pathA, JSON.stringify(packageA));
  await writeFile(pathB, JSON.stringify(packageB));
  await writeFile(credA, JSON.stringify(scopeA.credential));
  await writeFile(credB, JSON.stringify(scopeB.credential));
  const idsOf = text => new Set((text.match(/v[fs]_[0-9a-f]{32}/g) ?? []));
  const idsA = idsOf(await readFile(pathA, 'utf8'));
  const idsB = idsOf(await readFile(pathB, 'utf8'));
  assert.equal(idsA.size, 2); // one frame + one symbol
  for (const id of idsA) assert.ok(!idsB.has(id));

  // CLI cross-scope compare with one credential per package.
  const cliCross = cli('compare', pathA, pathB, credA, credB);
  assert.equal(cliCross.scope.sameGrant, false);
  assert.equal(cliCross.counts.framesMatched, 0);

  // A single credential cannot authenticate a package from the other scope.
  const wrongSingle = cliFailure('compare', pathA, pathB, credA);
  assert.equal(wrongSingle.status, 1);
  assert.equal(wrongSingle.error, 'EXTERNAL_AUTH_FAILED');

  // Each package verifies standalone with its own pre-held credential.
  assert.equal(cli('verify', pathA, credA).status, 'verified');
  assert.equal(cli('verify', pathB, credB).status, 'verified');
});

test('venue explain maps every public conclusion to real load and symbol testimony, including shared routine names', async t => {
  const directory = await temporary(t);
  const alphaBuild = 'c'.repeat(64);
  const betaBuild = 'd'.repeat(64);
  const images = [
    {
      id: 11, name: 'component-alpha', buildId: alphaBuild,
      symbols: [{ offset: '10', size: '20', name: 'common_routine' }]
    },
    {
      id: 22, name: 'component-beta', buildId: betaBuild,
      symbols: [{ offset: '10', size: '20', name: 'common_routine' }]
    }
  ];
  const fixture = input([
    map(0, 0x7a5a000, { pid: 1, a: 11 }),
    map(0, 0x7a5a000, { pid: 2, a: 22 }),
    begin(1, 1, 10, { pid: 1 }),
    begin(1, 1, 10, { pid: 2 }),
    enter(2, 0x7a5a010, { pid: 1 }),
    enter(2, 0x7a5a010, { pid: 2 }),
    leave(20, 0x7a5a010, { pid: 1 }),
    leave(20, 0x7a5a010, { pid: 2 }),
    end(21, 1, { pid: 1 }),
    end(21, 1, { pid: 2 })
  ], 3n, { changes: { images } });

  const capturePath = join(directory, 'rehearsal.vtr');
  const manifestPath = join(directory, 'rehearsal.json');
  const bundlePath = join(directory, 'rehearsal.bundle.json');
  const packagePath = join(directory, 'rehearsal.ext.json');
  const grantPath = join(directory, 'scope.json');
  const credentialPath = join(directory, 'scope.cred.json');
  await writeFile(capturePath, fixture.capture);
  await writeFile(manifestPath, fixture.manifest);
  cli('analyze', capturePath, manifestPath, '--out', bundlePath);

  const credential = mintCredentialRecord();
  await writeFile(credentialPath, JSON.stringify(credential));
  const grantId = 'grnt_' + 'e'.repeat(32);
  await writeFile(grantPath, JSON.stringify({
    format: 'venue-grant/1',
    grantId,
    credentialId: credential.credentialId,
    credential: credential.secret,
    policy: {
      frames: [
        { pid: 1, thread: 1, id: '1' },
        { pid: 2, thread: 1, id: '1' }
      ],
      symbols: [
        { buildId: alphaBuild, offset: '10' },
        { buildId: betaBuild, offset: '10' }
      ]
    }
  }));
  const exported = cli('export', bundlePath, grantPath, '--out', packagePath);
  assert.equal(exported.state, 'saved');

  const proof = cli('explain-external', packagePath, capturePath, manifestPath,
    '--grant', grantPath);
  // The generic explain verb auto-detects external packages too.
  const proofGeneric = cli('explain', packagePath, capturePath, manifestPath,
    '--grant', grantPath);
  assert.deepEqual(proof.publicIndex, proofGeneric.publicIndex);

  assert.equal(proof.format, 'venue-external-explain/1');
  assert.equal(proof.frames.length, 2);
  assert.equal(proof.publicIndex.frames.length, 2);
  assert.equal(proof.publicIndex.symbols.length, 2);

  const symbols = proof.publicIndex.symbols;
  assert.deepEqual(symbols.map(row => row.name), ['common_routine', 'common_routine']);
  assert.notEqual(symbols[0].publicSymbolId, symbols[1].publicSymbolId);
  assert.deepEqual(symbols.map(row => row.imageId).sort(), [11, 22]);
  assert.deepEqual(symbols.map(row => row.imageName).sort(), ['component-alpha', 'component-beta']);
  assert.deepEqual(symbols.map(row => row.buildId).sort(), [alphaBuild, betaBuild]);

  const byImage = new Map(proof.frames.map(frame => [frame.internalFrame.pid, frame]));
  const alphaProof = byImage.get(1);
  const betaProof = byImage.get(2);
  assert.equal(alphaProof.mappingTestimony[0].imageName, 'component-alpha');
  assert.equal(alphaProof.mappingTestimony[0].imageId, 11);
  assert.equal(alphaProof.mappingTestimony[0].base, '7a5a000');
  assert.equal(alphaProof.opening.record, 3);
  assert.equal(alphaProof.closure.record, 9);
  assert.equal(alphaProof.symbolTestimony[0].name, 'common_routine');
  assert.equal(alphaProof.symbolTestimony[0].publicSymbolId, symbols.find(s => s.imageId === 11).publicSymbolId);
  assert.equal(betaProof.mappingTestimony[0].imageName, 'component-beta');
  assert.equal(betaProof.mappingTestimony[0].base, '7a5a000');
  assert.equal(betaProof.opening.record, 4);
  assert.equal(betaProof.closure.record, 10);

  // The delivered package itself stays free of the venue identities and addresses.
  const packageText = await readFile(packagePath, 'utf8');
  for (const token of ['component-alpha', 'component-beta', alphaBuild, betaBuild, '7a5a000', 'common_routine']) {
    assert.ok(!packageText.includes(token), 'package leaked ' + token);
  }
  const pkg = JSON.parse(packageText);
  verifyExternalPackage(pkg, credential);
  assert.equal(pkg.disclosure.frames.map(f => f.verdict).join(','), 'attributed,attributed');

  // The proof is a true replay binding: unrelated evidence cannot explain it.
  const unrelated = input(simpleFrame());
  const grantBytes = await readFile(grantPath);
  const packageBytes = await readFile(packagePath);
  assert.throws(() => explainExternalPackage(packageBytes, grantBytes,
    unrelated.capture, unrelated.manifest), { code: 'REPLAY_MISMATCH' });
});

test('explicit symbol scope withholds non-granted routine time while accounting still closes', () => {
  const credential = mintCredentialRecord();
  const grant = parseGrant(Buffer.from(JSON.stringify(mintGrantRecord({ credential, all: false }))));
  // Replace the empty policy with a single authorized symbol (compose at 0x30).
  grant.policy.framesAll = true;
  grant.policy.frames = null;
  grant.policy.symbolsAll = false;
  grant.policy.symbols = [{ buildId: 'a'.repeat(64), offset: '30' }];

  const nested = report([
    map(0),
    begin(2),
    enter(3),
    enter(8, 0x103f),
    leave(23, 0x103f),
    enter(25, 0x1070),
    leave(26, 0x1070),
    leave(29),
    end(31)
  ]);
  const pkg = buildExternalPackage(nested, grant);
  const frame = pkg.disclosure.frames[0];
  assert.equal(frame.symbols.length, 1);
  assert.equal(frame.symbols[0].publicSymbolId,
    publicSymbolId(credential.secret, grant.grantId, 'a'.repeat(64) + ':30'));
  assert.equal(frame.symbols[0].ns, '15');
  assert.equal(frame.withheldSymbolNs, '10'); // decode
  // Offline verification re-checks the closed bucket accounting and accepts
  // the signed verdict even though the leading routine is only partially named.
  assert.equal(verifyExternalPackage(pkg, credential).status, 'verified');

  // A full-disclosure projection under the SAME scope id/credential so the
  // compare stays within one authorization namespace.
  const fullSameScope = {
    ...grant,
    policy: { ...grant.policy, symbolsAll: true, symbols: null }
  };
  const full = buildExternalPackage(nested, fullSameScope);
  const comparison = compareExternalPackages(full, pkg, credential);
  assert.equal(comparison.scope.sameGrant, true);
  const row = comparison.frames[0];
  assert.equal(row.durationDeltaNs, '0');
  assert.equal(row.symbolCoverage, 'policy-partial');
  assert.equal(row.withheldSymbolDeltaNs, '10');
  const composeRow = row.symbols.find(s => s.publicSymbolId === frame.symbols[0].publicSymbolId);
  assert.equal(composeRow.disposition, 'observed');
  assert.equal(composeRow.deltaNs, '0');
  const decodeId = publicSymbolId(credential.secret, full.grantId, 'a'.repeat(64) + ':10');
  const decodeRow = row.symbols.find(s => s.publicSymbolId === decodeId);
  assert.equal(decodeRow.disposition, 'unverifiable');
  assert.equal(decodeRow.reason, 'symbol-not-disclosed');
});

test('public show filters by verdict and refuses internal coordinate filters', () => {
  const { credential, grant } = fullGrant();
  const pkg = buildExternalPackage(report(simpleFrame()), grant);
  const view = selectPublicFrames(pkg, { verdict: 'attributed' });
  assert.equal(view.format, 'venue-external-show/1');
  assert.equal(view.authenticated, false);
  assert.equal(view.count, 1);
  assert.equal(view.frames[0].publicFrameId, pkg.disclosure.frames[0].publicFrameId);

  const authenticated = selectPublicFrames(pkg, {}, credential);
  assert.equal(authenticated.authenticated, true);

  assert.throws(() => selectPublicFrames(pkg, { pid: 1 }), { code: 'INVALID_FILTER' });
  assert.throws(() => selectPublicFrames(pkg, { verdict: 'nope' }), { code: 'INVALID_FILTER' });
});
