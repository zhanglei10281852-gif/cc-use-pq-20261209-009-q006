import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { EvidenceError } from '../contracts.mjs';

export const EXTERNAL_FORMAT = 'venue-external/1';
export const CREDENTIAL_FORMAT = 'venue-credential/1';
export const GRANT_FORMAT = 'venue-grant/1';

const MAC_LABEL = 'venue-trace/external-package-mac/v1';
const PSEUDONYM_LABEL = 'venue-trace/pseudonym/v1';

/**
 * The verification credential is a 32-byte secret delivered to the external
 * maintainer out of band. It is never embedded in an external package.
 */
export function generateSecret() {
  return randomBytes(32).toString('hex');
}

export function secretBytes(secret) {
  if (typeof secret !== 'string' || !/^[0-9a-f]{64}$/.test(secret)) {
    throw new EvidenceError('INVALID_CREDENTIAL', 'credential secret must be 64 lowercase hex characters');
  }
  return Buffer.from(secret, 'hex');
}

/**
 * Domain-separated key derivation from the shared credential. Every use
 * (package authentication, scope-scoped pseudonyms) gets its own key.
 */
export function deriveKey(secret, label) {
  return createHmac('sha256', secretBytes(secret)).update(label).digest();
}

export function macKeyFor(secret) {
  return deriveKey(secret, MAC_LABEL);
}

export function pseudonymKeyFor(secret, grantId) {
  expectGrantId(grantId);
  return deriveKey(secret, PSEUDONYM_LABEL + ':' + grantId);
}

export function expectGrantId(grantId) {
  if (typeof grantId !== 'string' || !/^grnt_[0-9a-f]{16,64}$/.test(grantId)) {
    throw new EvidenceError('INVALID_GRANT', 'grant identifier must look like grnt_<hex>');
  }
}

export function hmacHex(key, message) {
  return createHmac('sha256', key).update(message).digest('hex');
}

/** Stable, deterministic authentication tag over the canonical signed body. */
export function tagFor(secret, canonicalBody) {
  return hmacHex(macKeyFor(secret), canonicalBody);
}

export function checkTag(secret, canonicalBody, expectedTag) {
  if (typeof expectedTag !== 'string' || !/^[0-9a-f]{64}$/.test(expectedTag)) {
    throw new EvidenceError('EXTERNAL_AUTH_FAILED', 'external package is missing a valid authentication tag');
  }
  const actual = Buffer.from(tagFor(secret, canonicalBody), 'hex');
  const expected = Buffer.from(expectedTag, 'hex');
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    throw new EvidenceError('EXTERNAL_AUTH_FAILED',
      'external package authentication failed: the credential does not match this scope');
  }
}

function pseudonym(key, prefix, message) {
  return prefix + hmacHex(key, message).slice(0, 32);
}

/**
 * Public frame handle. Derived from the venue-internal process/thread/frame
 * coordinate under a per-grant key, so the same frame gets one stable handle
 * for repeated exports inside a grant and unrelated handles across grants.
 */
export function publicFrameId(secret, grantId, pid, thread, frameId) {
  const key = pseudonymKeyFor(secret, grantId);
  return pseudonym(key, 'vf_', 'frame/' + pid + '/' + thread + '/' + frameId);
}

/**
 * Public routine/symbol handle. The derivation message uses the full internal
 * symbol identity (build identifier plus relative offset), so two components
 * that export a routine with the same name receive distinct public handles.
 */
export function publicSymbolId(secret, grantId, symbolKey) {
  if (typeof symbolKey !== 'string' || !/^[a-f0-9]{64}:[0-9a-f]{1,16}$/.test(symbolKey)) {
    throw new EvidenceError('INVALID_SYMBOL_IDENTITY', 'symbol identity must be buildId:offset');
  }
  const key = pseudonymKeyFor(secret, grantId);
  return pseudonym(key, 'vs_', 'symbol/' + symbolKey);
}

export function newCredentialId() {
  return 'cred_' + randomBytes(8).toString('hex');
}

export function newGrantId() {
  return 'grnt_' + randomBytes(16).toString('hex');
}
