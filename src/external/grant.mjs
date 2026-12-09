import {
  EvidenceError, expect, parseJson, readBounded, text
} from '../contracts.mjs';
import {
  CREDENTIAL_FORMAT, GRANT_FORMAT, generateSecret, newCredentialId, newGrantId, secretBytes
} from './crypto.mjs';

export const MAX_GRANT_BYTES = 1024 * 1024;
const HEX64 = /^[a-f0-9]{64}$/;
const HEX_OFFSET = /^(0|[1-9a-f][0-9a-f]{0,15})$/;
const DECIMAL_ID = /^(0|[1-9][0-9]{0,19})$/;

function fail(detail, code = 'INVALID_GRANT') {
  throw new EvidenceError(code, detail);
}

function asPositiveInt(value, label) {
  if (!Number.isSafeInteger(value) || value < 1 || value > 0xffffffff) {
    fail(label + ' must be a positive uint32');
  }
  return value;
}

function asFrameCoordinate(row, label) {
  if (row === null || typeof row !== 'object' || Array.isArray(row)) {
    fail(label + ' must be an object with pid, thread and id');
  }
  const allowed = ['pid', 'thread', 'id'];
  for (const key of Object.keys(row)) {
    if (!allowed.includes(key)) fail(label + ' has unexpected field ' + key);
  }
  expect(Object.hasOwn(row, 'pid') && Object.hasOwn(row, 'thread') && Object.hasOwn(row, 'id'),
    'INVALID_GRANT', label + ' lacks pid/thread/id');
  const pid = asPositiveInt(row.pid, label + ' pid');
  const thread = asPositiveInt(row.thread, label + ' thread');
  if (typeof row.id !== 'string' || !DECIMAL_ID.test(row.id)) {
    fail(label + ' id must be a canonical positive decimal string');
  }
  return { pid, thread, id: row.id };
}

function asSymbolReference(row, label) {
  if (typeof row === 'string') {
    const match = /^([a-f0-9]{64}):([0-9a-f]{1,16})$/.exec(row);
    if (match === null) fail(label + ' string must be buildId:offset');
    return { buildId: match[1], offset: match[2] };
  }
  if (row === null || typeof row !== 'object' || Array.isArray(row)) {
    fail(label + ' must be a buildId/offset object or buildId:offset string');
  }
  const allowed = ['buildId', 'offset'];
  for (const key of Object.keys(row)) {
    if (!allowed.includes(key)) fail(label + ' has unexpected field ' + key);
  }
  if (typeof row.buildId !== 'string' || !HEX64.test(row.buildId)) {
    fail(label + ' buildId must be 64 lowercase hex characters');
  }
  if (typeof row.offset !== 'string' || !HEX_OFFSET.test(row.offset)) {
    fail(label + ' offset must be canonical lowercase hex');
  }
  return { buildId: row.buildId, offset: row.offset };
}

/**
 * Validate a venue-side grant. A grant is the disclosure authorization: it
 * names the opaque scope id, the shared verification credential and the exact
 * frame/symbol coordinates that may leave the venue. Grant files never leave
 * the venue; only the signed external package and the credential do.
 */
export function parseGrant(bytes) {
  const raw = parseJson(bytes, 'grant');
  if (raw.format !== GRANT_FORMAT) fail('unsupported grant format', 'INVALID_SCHEMA');
  const allowed = ['format', 'grantId', 'credentialId', 'credential', 'label', 'scenario', 'profile', 'policy'];
  for (const key of Object.keys(raw)) {
    if (!allowed.includes(key)) fail('grant has unexpected field ' + key);
  }
  if (typeof raw.grantId !== 'string' || !/^grnt_[0-9a-f]{16,64}$/.test(raw.grantId)) {
    fail('grantId must be grnt_<hex>');
  }
  secretBytes(raw.credential); // validates shape
  const grant = {
    format: GRANT_FORMAT,
    grantId: raw.grantId,
    credential: raw.credential
  };
  if (typeof raw.credentialId === 'string' && raw.credentialId.length > 0) {
    if (!/^cred_[0-9a-f]{8,32}$/.test(raw.credentialId)) fail('credentialId must look like cred_<hex>');
    grant.credentialId = raw.credentialId;
  } else {
    grant.credentialId = newCredentialId();
  }
  if (raw.label !== undefined) grant.label = text(raw.label, 'grant label', 128);
  if (raw.scenario !== undefined) grant.scenario = text(raw.scenario, 'grant scenario', 128);
  if (raw.profile !== undefined) grant.profile = text(raw.profile, 'grant profile', 128);

  const policy = raw.policy;
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) {
    fail('grant policy must be an object');
  }
  const policyAllowed = ['frames', 'symbols', 'revealNames'];
  for (const key of Object.keys(policy)) {
    if (!policyAllowed.includes(key)) fail('policy has unexpected field ' + key);
  }
  if (policy.revealNames !== undefined && typeof policy.revealNames !== 'boolean') {
    fail('policy.revealNames must be a boolean');
  }
  grant.policy = { revealNames: policy.revealNames === true };

  if (policy.frames === '*') {
    grant.policy.framesAll = true;
    grant.policy.frames = null;
  } else {
    if (!Array.isArray(policy.frames)) fail('policy.frames must be an array of coordinates or "*"');
    expect(policy.frames.length <= 24000, 'INVALID_GRANT', 'grant lists too many frames');
    grant.policy.frames = policy.frames.map((row, index) => asFrameCoordinate(row, 'policy.frames[' + index + ']'));
    const seen = new Set();
    for (const frame of grant.policy.frames) {
      const key = frame.pid + '/' + frame.thread + '/' + frame.id;
      if (seen.has(key)) fail('duplicate granted frame coordinate ' + key);
      seen.add(key);
    }
    grant.policy.framesAll = false;
  }

  if (policy.symbols === undefined || policy.symbols === '*') {
    // Omitted or "*" authorizes every symbol belonging to a granted frame.
    grant.policy.symbolsAll = true;
    grant.policy.symbols = null;
  } else {
    if (!Array.isArray(policy.symbols)) fail('policy.symbols must be an array of identities, "*" or omitted');
    expect(policy.symbols.length <= 32768, 'INVALID_GRANT', 'grant lists too many symbols');
    grant.policy.symbols = policy.symbols.map((row, index) => asSymbolReference(row, 'policy.symbols[' + index + ']'));
    const seen = new Set();
    for (const symbol of grant.policy.symbols) {
      const key = symbol.buildId + ':' + symbol.offset;
      if (seen.has(key)) fail('duplicate granted symbol identity ' + key);
      seen.add(key);
    }
    grant.policy.symbolsAll = false;
  }
  return grant;
}

export async function loadGrant(path) {
  return parseGrant(await readBounded(path, MAX_GRANT_BYTES));
}

export function parseCredential(bytes) {
  const raw = parseJson(bytes, 'credential');
  // A grant file may also be presented as the verification credential because
  // it embeds the same shared secret.
  if (raw.format === GRANT_FORMAT) {
    return parseGrant(bytes);
  }
  if (raw.format !== CREDENTIAL_FORMAT) fail('unsupported credential format', 'INVALID_SCHEMA');
  const allowed = ['format', 'credentialId', 'secret'];
  for (const key of Object.keys(raw)) {
    if (!allowed.includes(key)) fail('credential has unexpected field ' + key);
  }
  secretBytes(raw.secret);
  const credential = { format: CREDENTIAL_FORMAT, secret: raw.secret };
  if (typeof raw.credentialId === 'string' && /^cred_[0-9a-f]{8,32}$/.test(raw.credentialId)) {
    credential.credentialId = raw.credentialId;
  }
  return credential;
}

export async function loadCredential(path) {
  return parseCredential(await readBounded(path, MAX_GRANT_BYTES));
}

/**
 * Accepts a parsed credential/grant object, a raw secret string or a Buffer
 * and returns the canonical secret hex string.
 */
export function credentialSecret(credential) {
  if (credential === null || credential === undefined) {
    throw new EvidenceError('INVALID_CREDENTIAL', 'a verification credential is required');
  }
  if (typeof credential === 'string') {
    secretBytes(credential);
    return credential;
  }
  if (Buffer.isBuffer(credential)) {
    expect(credential.length === 32, 'INVALID_CREDENTIAL', 'credential buffer must be 32 bytes');
    return credential.toString('hex');
  }
  if (typeof credential === 'object') {
    if (typeof credential.secret === 'string') {
      secretBytes(credential.secret);
      return credential.secret;
    }
    if (typeof credential.credential === 'string') {
      secretBytes(credential.credential);
      return credential.credential;
    }
  }
  throw new EvidenceError('INVALID_CREDENTIAL', 'credential must be a credential file, grant file or secret');
}

export function mintCredentialRecord() {
  return {
    format: CREDENTIAL_FORMAT,
    credentialId: newCredentialId(),
    secret: generateSecret()
  };
}

export function mintGrantRecord({ credential = null, label = undefined, all = false } = {}) {
  const record = credential ?? mintCredentialRecord();
  const grant = {
    format: GRANT_FORMAT,
    grantId: newGrantId(),
    credentialId: record.credentialId,
    credential: record.secret ?? record.credential,
    policy: all ? { frames: '*', symbols: '*' } : { frames: [], symbols: [] }
  };
  if (label !== undefined) grant.label = label;
  return grant;
}

export function frameGranted(grant, frame) {
  if (grant.policy.framesAll) return true;
  return grant.policy.frames.some(coordinate =>
    coordinate.pid === frame.pid && coordinate.thread === frame.thread && coordinate.id === frame.id);
}

export function symbolGranted(grant, symbolKey) {
  if (grant.policy.symbolsAll) return true;
  const separator = symbolKey.indexOf(':');
  const buildId = symbolKey.slice(0, separator);
  const offset = symbolKey.slice(separator + 1);
  return grant.policy.symbols.some(reference =>
    reference.buildId === buildId && reference.offset === offset);
}
