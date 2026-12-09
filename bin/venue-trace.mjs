#!/usr/bin/env node
import { open } from 'node:fs/promises';
import { analyzeFiles, verifyInputs } from '../src/analyze.mjs';
import { expect } from '../src/contracts.mjs';
import { packReport, publishBundle, readBundle } from '../src/evidence/bundle.mjs';
import { compareReports, selectFrames } from '../src/evidence/inspect.mjs';
import { timelineFiles } from '../src/evidence/timeline.mjs';
import { explainFiles } from '../src/evidence/explain.mjs';
import {
  exportExternalFiles, readExternalPackage, verifyExternalFiles
} from '../src/external/package.mjs';
import { compareExternalPackages } from '../src/external/compare.mjs';
import { selectPublicFrames } from '../src/external/view.mjs';
import { explainExternalFiles } from '../src/external/explain.mjs';
import { loadCredential, mintCredentialRecord, mintGrantRecord } from '../src/external/grant.mjs';

const VALUE_FLAGS = new Set([
  'out', 'from', 'to', 'pid', 'thread', 'verdict', 'after', 'limit',
  'frame', 'grant', 'credential', 'credential-a', 'credential-b', 'label'
]);

// `arguments` is the set of accepted positional-path counts.
const commands = new Map([
  ['analyze', { arguments: [2], flags: ['out'] }],
  ['show', { arguments: [1], flags: ['from', 'to', 'pid', 'thread', 'verdict', 'credential'] }],
  ['timeline', { arguments: [2], flags: ['from', 'to', 'pid', 'thread', 'after', 'limit'] }],
  ['compare', { arguments: [2, 3, 4], flags: ['credential', 'credential-a', 'credential-b'] }],
  ['verify', { arguments: [3, 2, 1], flags: ['credential'] }],
  ['explain', { arguments: [3], flags: ['pid', 'thread', 'frame', 'grant'] }],
  ['export', { arguments: [2], flags: ['out'] }],
  ['export-external', { arguments: [2], flags: ['out'] }],
  ['pack-external', { arguments: [2], flags: ['out'] }],
  ['export-package', { arguments: [2], flags: ['out'] }],
  ['mint-credential', { arguments: [1], flags: [] }],
  ['issue-credential', { arguments: [1], flags: [] }],
  ['new-credential', { arguments: [1], flags: [] }],
  ['credential-new', { arguments: [1], flags: [] }],
  ['mint-grant', { arguments: [1], flags: ['credential', 'label'], booleans: ['all'] }],
  ['grant-new', { arguments: [1], flags: ['credential', 'label'], booleans: ['all'] }],
  ['verify-external', { arguments: [2], flags: [] }],
  ['verify-package', { arguments: [2], flags: [] }],
  ['xverify', { arguments: [2], flags: [] }],
  ['compare-external', { arguments: [2, 3, 4], flags: ['credential', 'credential-a', 'credential-b'] }],
  ['compare-packages', { arguments: [2, 3, 4], flags: ['credential', 'credential-a', 'credential-b'] }],
  ['xcompare', { arguments: [2, 3, 4], flags: ['credential', 'credential-a', 'credential-b'] }],
  ['explain-external', { arguments: [3], flags: ['grant'] }],
  ['explain-package', { arguments: [3], flags: ['grant'] }],
  ['xexplain', { arguments: [3], flags: ['grant'] }]
]);

// Allow the grouped form `venue-trace external <verb> ...` / `ext <verb> ...`.
const EXTERNAL_GROUP = {
  export: 'export-external',
  pack: 'pack-external',
  'export-package': 'export-package',
  verify: 'verify-external',
  'verify-package': 'verify-package',
  compare: 'compare-external',
  'compare-packages': 'compare-packages',
  show: 'show',
  explain: 'explain-external',
  'explain-package': 'explain-package',
  'mint-credential': 'mint-credential',
  'credential': 'mint-credential',
  'mint-grant': 'mint-grant',
  grant: 'grant-new'
};

const help = [
  'Venue Trace',
  '  Venue-internal workflow (capture + manifest stay inside the venue):',
  '  analyze CAPTURE MANIFEST [--out FILE]',
  '  show BUNDLE [--from NS] [--to NS] [--pid PID] [--thread TID] [--verdict VERDICT]',
  '  timeline CAPTURE MANIFEST [--from NS] [--to NS] [--pid PID] [--thread TID] [--after SEQ] [--limit N]',
  '  compare BASELINE_BUNDLE CANDIDATE_BUNDLE',
  '  verify BUNDLE CAPTURE MANIFEST',
  '  explain BUNDLE CAPTURE MANIFEST --pid PID --thread TID --frame ID',
  '',
  '  External evidence workflow (offline maintainer side):',
  '  mint-credential CREDENTIAL_FILE',
  '  mint-grant GRANT_FILE [--credential CREDENTIAL_FILE] [--label TEXT] [--all]',
  '  export BUNDLE GRANT_FILE [--out PACKAGE_FILE]',
  '  verify PACKAGE CREDENTIAL_FILE',
  '  compare PACKAGE_A PACKAGE_B [CREDENTIAL_FILE [CREDENTIAL_B_FILE]] [--credential CRED]',
  '  show PACKAGE [--verdict VERDICT] [--credential CREDENTIAL_FILE]',
  '  explain-external PACKAGE CAPTURE MANIFEST --grant GRANT_FILE',
  '',
  '  Aliases: export-external/pack-external, verify-external/verify-package/xverify,',
  '  compare-external/compare-packages/xcompare, explain-external/explain-package/xexplain,',
  '  mint-credential/issue-credential, mint-grant/grant-new. A grouped form is also',
  '  accepted: `venue-trace external <verb> ...` (or `ext <verb> ...`). The generic',
  '  verify/compare/show/explain subcommands detect venue-external packages automatically.'
].join('\n');

function parse(argv) {
  const [command, ...tokens] = argv;
  const usage = commands.get(command);
  expect(usage !== undefined, 'USAGE', 'unknown command; see --help');
  const paths = [];
  const options = new Map();
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    if (!token.startsWith('--')) {
      paths.push(token);
      continue;
    }
    const name = token.slice(2);
    expect(usage.flags.includes(name) || (usage.booleans ?? []).includes(name),
      'USAGE', 'invalid option ' + token);
    expect(!options.has(name), 'USAGE', 'duplicate option ' + token);
    if ((usage.booleans ?? []).includes(name)) {
      options.set(name, true);
      continue;
    }
    expect(VALUE_FLAGS.has(name), 'USAGE', 'option ' + token + ' is not value-taking');
    const value = tokens[++index];
    expect(value !== undefined && value.length > 0 && !value.startsWith('--'),
      'USAGE', token + ' needs a value');
    options.set(name, value);
  }
  expect(usage.arguments.includes(paths.length), 'USAGE',
    'incorrect number of paths for ' + command + '; see --help');
  return { command, paths, options };
}

function numericOption(options, name) {
  const value = options.get(name);
  if (value === undefined) return undefined;
  expect(/^[1-9][0-9]{0,9}$/.test(value), 'USAGE', '--' + name + ' must be a positive integer');
  return Number(value);
}

async function peekFormat(path) {
  const file = await open(path, 'r');
  try {
    const buffer = Buffer.alloc(1024);
    const { bytesRead } = await file.read(buffer, 0, buffer.length, 0);
    const head = buffer.subarray(0, bytesRead).toString('utf8');
    const match = /"format"\s*:\s*"([^"]+)"/.exec(head);
    return match ? match[1] : null;
  } finally {
    await file.close();
  }
}

async function writeNewFile(path, data) {
  const file = await open(path, 'wx', 0o600);
  try {
    await file.writeFile(data);
    await file.sync();
  } finally {
    await file.close();
  }
}

async function handleVerify({ paths, options }) {
  if (paths.length === 3) {
    const bundle = await readBundle(paths[0]);
    const actual = await verifyInputs(bundle.report, paths[1], paths[2]);
    expect(packReport(actual).reportSha256 === bundle.reportSha256,
      'REPLAY_MISMATCH', 'the bundled report differs from recomputed evidence');
    return { run: actual.run, reportSha256: bundle.reportSha256, status: 'verified' };
  }
  const packagePath = paths[0];
  const credentialPath = paths.length === 2 ? paths[1] : options.get('credential');
  expect(credentialPath !== undefined, 'USAGE',
    'external verify requires PACKAGE CREDENTIAL (or --credential CREDENTIAL)');
  return verifyExternalFiles(packagePath, credentialPath);
}

async function resolveCompareCredentials(paths, options) {
  const positional = [];
  if (paths.length >= 3) positional.push(paths[2]);
  if (paths.length >= 4) positional.push(paths[3]);
  const flagA = options.get('credential-a') ?? options.get('credential');
  const flagB = options.get('credential-b');
  const sources = [];
  if (positional.length === 1) sources.push(positional[0], positional[0]);
  else if (positional.length === 2) sources.push(positional[0], positional[1]);
  else if (flagA !== undefined) sources.push(flagA, flagB ?? flagA);
  const loaded = await Promise.all(sources.map(source => loadCredential(source)));
  if (loaded.length === 0) return null;
  if (loaded.length === 1 || (loaded[0] === loaded[1])) return loaded[0];
  return [loaded[0], loaded[1]];
}

async function handleCompare({ paths, options }) {
  const [formatA, formatB] = await Promise.all([peekFormat(paths[0]), peekFormat(paths[1])]);
  const external = formatA === 'venue-external/1' || formatB === 'venue-external/1';
  if (!external) {
    expect(formatA === 'venue-bundle/1' && formatB === 'venue-bundle/1',
      'INCOMPATIBLE_PACKAGE', 'compare expects two venue bundles or two external packages');
    const [first, second] = await Promise.all(paths.slice(0, 2).map(readBundle));
    return compareReports(first.report, second.report);
  }
  expect(formatA === 'venue-external/1' && formatB === 'venue-external/1',
    'INCOMPATIBLE_PACKAGE', 'cannot compare an internal bundle with an external package');
  const [first, second] = await Promise.all([
    readExternalPackage(paths[0]),
    readExternalPackage(paths[1])
  ]);
  const credentials = await resolveCompareCredentials(paths, options);
  return compareExternalPackages(first, second, credentials);
}

async function handleShow({ paths, options }) {
  const format = await peekFormat(paths[0]);
  if (format === 'venue-external/1') {
    const pkg = await readExternalPackage(paths[0]);
    const credentialPath = options.get('credential');
    const credential = credentialPath === undefined ? undefined : await loadCredential(credentialPath);
    return selectPublicFrames(pkg, {
      from: options.get('from'),
      to: options.get('to'),
      pid: numericOption(options, 'pid'),
      thread: numericOption(options, 'thread'),
      verdict: options.get('verdict')
    }, credential);
  }
  expect(format === 'venue-bundle/1', 'INVALID_SCHEMA', 'show expects a venue bundle or external package');
  const { report } = await readBundle(paths[0]);
  return selectFrames(report, {
    from: options.get('from'),
    to: options.get('to'),
    pid: numericOption(options, 'pid'),
    thread: numericOption(options, 'thread'),
    verdict: options.get('verdict')
  });
}

async function handleExplain({ paths, options }) {
  const grantPath = options.get('grant');
  const format = await peekFormat(paths[0]);
  if (grantPath !== undefined || format === 'venue-external/1') {
    expect(grantPath !== undefined, 'USAGE',
      'explaining an external package requires --grant GRANT_FILE (venue side)');
    return explainExternalFiles(paths[0], paths[1], paths[2], grantPath);
  }
  return explainFiles(paths[0], paths[1], paths[2], {
    pid: numericOption(options, 'pid'),
    thread: numericOption(options, 'thread'),
    frame: options.get('frame')
  });
}

async function handleExport({ paths, options }) {
  return exportExternalFiles(paths[0], paths[1], options.get('out'));
}

async function handleMintCredential({ paths }) {
  const credential = mintCredentialRecord();
  await writeNewFile(paths[0], JSON.stringify(credential, null, 2) + '\n');
  return credential;
}

async function handleMintGrant({ paths, options }) {
  let credential = null;
  const credentialPath = options.get('credential');
  if (credentialPath !== undefined) credential = await loadCredential(credentialPath);
  const grant = mintGrantRecord({
    credential,
    label: options.get('label'),
    all: options.has('all')
  });
  await writeNewFile(paths[0], JSON.stringify(grant, null, 2) + '\n');
  return grant;
}

async function run({ command, paths, options }) {
  switch (command) {
    case 'analyze': {
      const report = await analyzeFiles(paths[0], paths[1]);
      const destination = options.get('out');
      return destination === undefined ? packReport(report) : await publishBundle(destination, report);
    }
    case 'show':
      return handleShow({ paths, options });
    case 'timeline':
      return timelineFiles(paths[0], paths[1], {
        from: options.get('from'),
        to: options.get('to'),
        pid: numericOption(options, 'pid'),
        thread: numericOption(options, 'thread'),
        after: numericOption(options, 'after'),
        limit: numericOption(options, 'limit')
      });
    case 'compare':
    case 'compare-external':
    case 'compare-packages':
    case 'xcompare':
      return handleCompare({ paths, options });
    case 'verify':
    case 'verify-external':
    case 'verify-package':
    case 'xverify':
      return handleVerify({ paths, options });
    case 'explain':
    case 'explain-external':
    case 'explain-package':
    case 'xexplain':
      return handleExplain({ paths, options });
    case 'export':
    case 'export-external':
    case 'pack-external':
    case 'export-package':
      return handleExport({ paths, options });
    case 'mint-credential':
    case 'issue-credential':
    case 'new-credential':
    case 'credential-new':
      return handleMintCredential({ paths });
    case 'mint-grant':
    case 'grant-new':
      return handleMintGrant({ paths, options });
  }
}

let argv = process.argv.slice(2);
if ((argv[0] === 'external' || argv[0] === 'ext') && EXTERNAL_GROUP[argv[1]] !== undefined) {
  argv = [EXTERNAL_GROUP[argv[1]], ...argv.slice(2)];
}
if (argv.length === 1 && (argv[0] === '--help' || argv[0] === 'help')) {
  process.stdout.write(help + '\n');
} else {
  try {
    const result = await run(parse(argv));
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } catch (error) {
    process.stderr.write(JSON.stringify({ error: error.code ?? 'FAILURE', detail: error.message }) + '\n');
    process.exitCode = error.code === 'USAGE' ? 2 : 1;
  }
}
