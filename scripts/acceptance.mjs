import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sha256 } from '../src/contracts.mjs';

const directory = await mkdtemp(join(tmpdir(), 'venue-acceptance-'));
const binary = join(directory, 'playback');
const options = { timeout: 15000, maxBuffer: 1024 * 1024 };
const cli = (...args) => JSON.parse(execFileSync(process.execPath,
  ['bin/venue-trace.mjs', ...args], options));

function readSymbols() {
  const wanted = new Set(['blend_scene', 'prepare_scene']);
  const output = execFileSync('nm', ['-n', '-S', '--defined-only', binary], {
    ...options,
    encoding: 'utf8'
  });
  const symbols = [];
  for (const line of output.split('\n')) {
    const [address, size, type, name] = line.trim().split(/\s+/);
    if (type !== 'T' || !wanted.has(name)) continue;
    symbols.push({
      offset: BigInt('0x' + address).toString(16),
      size: BigInt('0x' + size).toString(16),
      name
    });
  }
  assert.equal(symbols.length, wanted.size);
  return symbols;
}

async function collect(mode, run, buildId, symbols) {
  const raw = join(directory, mode + '.vtr');
  const manifest = join(directory, mode + '.json');
  const bundle = join(directory, mode + '.evidence.json');
  const capture = execFileSync(binary, [mode, run], options);
  await writeFile(raw, capture);
  await writeFile(manifest, JSON.stringify({
    format: 'venue-manifest/1',
    run,
    scenario: 'immersive-rehearsal',
    profile: 'stage-a',
    captureSha256: sha256(capture),
    images: [{ id: 1, name: 'playback', buildId, symbols }]
  }));
  const saved = cli('analyze', raw, manifest, '--out', bundle);
  assert.equal(saved.state, 'saved');
  assert.equal(cli('verify', bundle, raw, manifest).reportSha256, saved.reportSha256);
  const evidence = cli('explain', bundle, raw, manifest, '--pid', '1', '--thread', '1', '--frame', '1');
  assert.equal(evidence.opening.kind, 'begin');
  assert.equal(evidence.closure.kind, 'end');
  assert.equal(evidence.mappings[0].buildId, buildId);
  const timeline = cli('timeline', raw, manifest, '--thread', '1', '--limit', '3');
  assert.equal(timeline.records[0].kind, 'map');
  assert.equal(timeline.records[2].addressSymbol.name, 'prepare_scene');
  assert.equal(timeline.nextAfter, 3);
  const shown = cli('show', bundle, '--thread', '1');
  assert.equal(shown.frames.length, 2);
  return { bundle, frames: shown.frames };
}

try {
  execFileSync('gcc', ['-std=c17', '-Wall', '-Wextra', '-Werror', '-O0',
    '-fPIE', '-pie', 'tests/native/playback.c', '-ldl', '-o', binary], options);
  const buildId = sha256(await readFile(binary));
  const symbols = readSymbols();
  const normal = await collect('normal', '11', buildId, symbols);
  const slow = await collect('slow', '12', buildId, symbols);
  const lost = await collect('lost', '13', buildId, symbols);
  assert.equal(normal.frames[0].verdict, 'within-budget');
  assert.equal(slow.frames[0].verdict, 'attributed');
  assert.equal(slow.frames[0].symbols[0].name, 'blend_scene');
  assert.equal(lost.frames[0].verdict, 'uncertain');
  assert.ok(BigInt(lost.frames[0].unknownNs) > 40000000n);
  assert.equal(lost.frames[1].unknownNs, '0');
  assert.equal(lost.frames[1].verdict, 'within-budget');
  const comparison = cli('compare', normal.bundle, slow.bundle);
  const partial = cli('compare', normal.bundle, lost.bundle);
  assert.equal(comparison.counts.comparable, 2);
  assert.equal(comparison.frames[0].symbols[0].name, 'blend_scene');
  assert.ok(BigInt(comparison.frames[0].durationDeltaNs) > 40000000n);
  assert.equal(partial.frames[0].disposition, 'partial-evidence');
  assert.equal(partial.frames[0].symbols, undefined);

  // External evidence package workflow with the real native playback.
  const vendorCredential = join(directory, 'vendor.cred.json');
  const credential = cli('mint-credential', vendorCredential);
  const grantPath = join(directory, 'scope.json');
  const grantId = 'grnt_' + 'a1b2'.repeat(8);
  await writeFile(grantPath, JSON.stringify({
    format: 'venue-grant/1',
    grantId,
    credentialId: credential.credentialId,
    credential: credential.secret,
    label: 'native-acceptance-review',
    policy: {
      frames: [
        { pid: 1, thread: 1, id: '1' },
        { pid: 1, thread: 1, id: '2' }
      ],
      symbols: symbols.map(symbol => ({ buildId, offset: symbol.offset }))
    }
  }));
  const external = {};
  for (const [mode, collected] of [['normal', normal], ['slow', slow], ['lost', lost]]) {
    const packagePath = join(directory, mode + '.external.json');
    external[mode] = packagePath;
    const exported = cli('export', collected.bundle, grantPath, '--out', packagePath);
    assert.equal(exported.state, 'saved');
    const verified = cli('verify', packagePath, vendorCredential);
    assert.equal(verified.status, 'verified');
    assert.equal(verified.grantId, grantId);
    assert.equal(verified.frameCount, 2);
  }
  // Repeated export of the same grant and bundle is byte-identical.
  const reExported = join(directory, 'normal.external.second.json');
  assert.equal(cli('export', normal.bundle, grantPath, '--out', reExported).state, 'saved');
  assert.equal(await readFile(external.normal, 'utf8'), await readFile(reExported, 'utf8'));

  const externalSlow = cli('compare', external.normal, external.slow, vendorCredential);
  assert.equal(externalSlow.scope.sameGrant, true);
  assert.equal(externalSlow.scope.authenticated, true);
  assert.equal(externalSlow.counts.framesMatched, 2);
  assert.equal(externalSlow.counts.symbolsObserved, 4);
  const slowFrame = externalSlow.frames.find(row => row.publicFrameId ===
    cli('show', external.slow, '--credential', vendorCredential).frames[0].publicFrameId);
  assert.equal(slowFrame.disposition, 'comparable');
  const blendRow = slowFrame.symbols.find(row => row.disposition === 'observed' &&
    BigInt(row.deltaNs) > 40000000n);
  assert.ok(blendRow, 'external compare must expose the observed blend_scene delta via a public handle');

  const externalLost = cli('compare', external.normal, external.lost, vendorCredential);
  const lostFrame = externalLost.frames[0];
  assert.equal(lostFrame.disposition, 'partial-evidence');
  assert.ok(BigInt(lostFrame.durationDeltaNs) > 40000000n,
    'observed frame duration difference must survive partial evidence');
  const unverifiable = lostFrame.symbols.filter(row => row.disposition === 'unverifiable');
  assert.ok(unverifiable.length >= 1, 'missing/withheld routine testimony must be marked unverifiable');
  assert.ok(unverifiable.every(row => row.deltaNs === null));
  assert.equal(externalLost.counts.symbolsUnverifiable, unverifiable.length);

  // A second authorization scope cannot correlate the same native symbols.
  const otherCredentialPath = join(directory, 'other.cred.json');
  const otherCredential = cli('mint-credential', otherCredentialPath);
  const otherGrantPath = join(directory, 'other-scope.json');
  await writeFile(otherGrantPath, JSON.stringify({
    format: 'venue-grant/1',
    grantId: 'grnt_' + 'f00d'.repeat(8),
    credentialId: otherCredential.credentialId,
    credential: otherCredential.secret,
    policy: { frames: '*', symbols: '*' }
  }));
  const otherSlow = join(directory, 'slow.other-scope.json');
  assert.equal(cli('export', slow.bundle, otherGrantPath, '--out', otherSlow).state, 'saved');
  const firstIds = new Set((await readFile(external.slow, 'utf8')).match(/v[fs]_[0-9a-f]{32}/g));
  const otherIds = new Set((await readFile(otherSlow, 'utf8')).match(/v[fs]_[0-9a-f]{32}/g));
  for (const id of firstIds) assert.ok(!otherIds.has(id), 'cross-scope public identifier leaked correlation');
  const crossScope = cli('compare', external.slow, otherSlow, vendorCredential, otherCredentialPath);
  assert.equal(crossScope.scope.sameGrant, false);
  assert.equal(crossScope.counts.framesMatched, 0);
  assert.ok(crossScope.frames.every(row => row.reason === 'cross-scope'));
  assert.equal(cli('verify', otherSlow, otherCredentialPath).status, 'verified');

  // Venue-side explanation of the external slow package reaches the real load
  // records and native symbol definitions, and the package never contains the
  // build id, the component name or the runtime load base.
  const proof = cli('explain-external', external.slow, join(directory, 'slow.vtr'),
    join(directory, 'slow.json'), '--grant', grantPath);
  assert.equal(proof.frames.length, 2);
  assert.ok(proof.publicIndex.symbols.some(row => row.name === 'blend_scene'));
  assert.ok(proof.publicIndex.symbols.some(row => row.name === 'prepare_scene'));
  const realBase = proof.frames[0].mappingTestimony[0].base;
  assert.ok(/^[0-9a-f]+$/.test(realBase) && realBase.length > 4, 'venue proof keeps the real base internally');
  const slowPackageText = await readFile(external.slow, 'utf8');
  for (const secret of [buildId, 'playback', realBase]) {
    assert.ok(!slowPackageText.includes(secret), 'external package leaked ' + secret.slice(0, 12));
  }
  const compareText = JSON.stringify(externalSlow);
  assert.ok(!compareText.includes(buildId) && !compareText.includes('playback'));

  process.stdout.write(JSON.stringify({
    normal: normal.frames.map(({ id, durationNs, verdict }) => ({ id, durationNs, verdict })),
    slow: slow.frames.map(({ id, durationNs, verdict, leadingSymbol }) =>
      ({ id, durationNs, verdict, leadingSymbol })),
    lost: lost.frames.map(({ id, durationNs, verdict, unknownNs }) =>
      ({ id, durationNs, verdict, unknownNs })),
    slowComparison: comparison.frames[0],
    lostComparison: partial.frames[0],
    external: {
      verified: { normal: cli('verify', external.normal, vendorCredential).status,
        slow: cli('verify', external.slow, vendorCredential).status,
        lost: cli('verify', external.lost, vendorCredential).status },
      slowCompare: { matched: externalSlow.counts.framesMatched,
        observedSymbols: externalSlow.counts.symbolsObserved,
        blendDelta: blendRow.deltaNs,
        frameDelta: slowFrame.durationDeltaNs },
      lostCompare: { disposition: lostFrame.disposition,
        durationDelta: lostFrame.durationDeltaNs,
        unverifiableSymbols: externalLost.counts.symbolsUnverifiable },
      crossScope: { sameGrant: crossScope.scope.sameGrant, rows: crossScope.frames.length },
      explainSymbols: proof.publicIndex.symbols.map(row => ({ id: row.publicSymbolId, name: row.name }))
    }
  }, null, 2) + '\n');
} finally {
  await rm(directory, { recursive: true, force: true });
}
