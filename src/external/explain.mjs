import { analyzeCapture } from '../analyze.mjs';
import { openCapture } from '../capture/format.mjs';
import { loadManifest } from '../address/catalog.mjs';
import {
  canonicalJson, expect, readBounded, sha256, MAX_MANIFEST_BYTES, MAX_TRACE_BYTES
} from '../contracts.mjs';
import { packReport } from '../evidence/bundle.mjs';
import { checkTag, publicFrameId, publicSymbolId } from './crypto.mjs';
import { frameGranted, parseGrant } from './grant.mjs';
import { buildExternalPackage, parseExternalPackage, signedBody } from './package.mjs';

const MAX_EXTERNAL_BYTES = 8 * 1024 * 1024;
const MAX_GRANT_BYTES = 1024 * 1024;

function boundary(event) {
  return {
    record: event.sequence,
    kind: event.kind,
    timeNs: event.tick.toString(),
    frame: event.a.toString()
  };
}

function relevantGap(event, frame) {
  return event.last > frame.startSequence &&
    (frame.endSequence === null || event.first < frame.endSequence);
}

/**
 * Collect the real load/unload and boundary testimony for one internal frame
 * that backs a public frame conclusion. This output is venue-internal: it may
 * carry absolute bases, extents, image identities and names.
 */
function frameProof(capture, manifest, frame, grant, publicRow) {
  const publicFrameId = publicRow.publicFrameId;
  const secret = grant.credential;
  const needed = new Set(frame.symbols.flatMap(symbol => symbol.mappings));
  const mappingRows = new Map();
  const baseIndex = new Map();
  const gaps = [];
  let opening = null;
  let closure = null;

  const mappingRowFor = (event) => {
    const image = manifest.images.get(Number(event.a));
    expect(image !== undefined, 'PROVENANCE_IMAGE', 'observed mapping lacks an image');
    const eligible = frame.symbols.filter(symbol => symbol.mappings.includes(event.sequence));
    return {
      record: event.sequence,
      timeNs: event.tick.toString(),
      pid: event.pid,
      imageId: image.id,
      imageName: image.name,
      buildId: image.buildId,
      base: event.b.toString(16),
      extent: event.c.toString(16),
      unload: null,
      symbols: eligible.map(symbol => ({
        publicSymbolId: publicSymbolId(secret, grant.grantId, symbol.key),
        key: symbol.key,
        name: symbol.name,
        offset: symbol.offset
      }))
    };
  };

  for (const event of capture.records()) {
    if (event.kind === 'loss') {
      if (relevantGap(event, frame)) {
        gaps.push({
          firstSequence: event.first,
          lastSequence: event.last,
          fromNs: event.from.toString(),
          untilNs: event.until.toString()
        });
      }
      continue;
    }
    const baseKey = event.pid + '/' + event.b.toString();
    if (event.kind === 'map') {
      baseIndex.set(baseKey, event.sequence);
      if (needed.has(event.sequence)) {
        expect(event.pid === frame.pid, 'PROVENANCE_MAPPING', 'symbol mapping record does not match process');
        mappingRows.set(event.sequence, mappingRowFor(event));
      }
      continue;
    }
    if (event.kind === 'unmap') {
      const mappedSequence = baseIndex.get(baseKey);
      if (mappedSequence !== undefined) {
        const row = mappingRows.get(mappedSequence);
        if (row !== undefined && row.unload === null && Number(event.a) === row.imageId) {
          row.unload = { record: event.sequence, timeNs: event.tick.toString() };
        }
        baseIndex.delete(baseKey);
      }
      continue;
    }
    if (event.sequence === frame.startSequence) {
      expect(event.kind === 'begin' && event.a.toString() === frame.id,
        'PROVENANCE_FRAME', 'frame opening does not match capture');
      opening = boundary(event);
    }
    if (frame.endSequence !== null && event.sequence === frame.endSequence) {
      expect(event.kind === (frame.status === 'superseded' ? 'begin' : 'end'),
        'PROVENANCE_FRAME', 'frame closing record has the wrong kind');
      closure = boundary(event);
    }
  }

  expect(opening !== null, 'PROVENANCE_MISSING', 'frame opening record is absent');
  expect(frame.endSequence === null || closure !== null,
    'PROVENANCE_MISSING', 'closing record is absent');
  for (const sequence of needed) {
    expect(mappingRows.has(sequence), 'PROVENANCE_MISSING', 'evidence references absent mapping record ' + sequence);
  }

  const symbolTestimony = frame.symbols
    .filter(symbol => grant.policy.symbolsAll ||
      grant.policy.symbols.some(ref => ref.buildId === symbol.key.slice(0, 64) &&
        ref.offset === symbol.offset))
    .map(symbol => {
      const separator = symbol.key.indexOf(':');
      const buildId = symbol.key.slice(0, separator);
      const offset = symbol.key.slice(separator + 1);
      const image = [...manifest.images.values()].find(candidate => candidate.buildId === buildId);
      expect(image !== undefined, 'PROVENANCE_IMAGE', 'symbol key has no manifest image');
      const definition = image.symbols.find(item => item.start === BigInt('0x' + offset));
      expect(definition !== undefined, 'PROVENANCE_SYMBOL', 'symbol definition is absent from manifest');
      const mappingRecords = [...symbol.mappings].sort((a, b) => a - b);
      return {
        publicSymbolId: publicSymbolId(secret, grant.grantId, symbol.key),
        internalKey: symbol.key,
        image: { id: image.id, name: image.name, buildId: image.buildId },
        offset: symbol.offset,
        size: (definition.end - definition.start).toString(16),
        name: symbol.name,
        ns: symbol.ns,
        mappingRecords,
        loadTestimony: mappingRecords.map(sequence => mappingRows.get(sequence))
      };
    });

  return {
    publicFrameId,
    publicConclusion: publicRow,
    internalFrame: {
      pid: frame.pid,
      thread: frame.thread,
      id: frame.id,
      startSequence: frame.startSequence,
      endSequence: frame.endSequence,
      startNs: frame.startNs,
      endNs: frame.endNs
    },
    opening,
    closure,
    gaps,
    mappingTestimony: [...mappingRows.values()].sort((a, b) => a.record - b.record),
    symbolTestimony
  };
}

/**
 * Venue-side explanation of every public conclusion in a delivered external
 * package, using the original capture, manifest and the venue grant. The
 * package is authenticated with the grant credential and rebound to a fresh
 * replay of the original evidence, so each public handle is traced to the
 * exact frame boundaries, load/unload records and manifest symbol definition.
 */
export function explainExternalPackage(packageBytes, grantBytes, captureBytes, manifestBytes) {
  const pkg = parseExternalPackage(packageBytes);
  const grant = parseGrant(grantBytes);
  checkTag(grant.credential, canonicalJson(signedBody(pkg)), pkg.authentication.tag);

  const reproduced = analyzeCapture(captureBytes, manifestBytes);
  const capture = openCapture(captureBytes);
  const manifest = loadManifest(manifestBytes, captureBytes, capture.run);

  // Rebuild the disclosure from the original evidence under the same grant;
  // the delivered package must be exactly that deterministic projection.
  const expected = buildExternalPackage(reproduced, grant);
  expect(canonicalJson(signedBody(expected)) === canonicalJson(signedBody(pkg)),
    'REPLAY_MISMATCH', 'the external package conclusions do not match the supplied trajectory and manifest');

  const frameByPublicId = new Map();
  for (const frame of reproduced.frames) {
    if (!frameGranted(grant, frame)) continue;
    const id = publicFrameId(grant.credential, grant.grantId, frame.pid, frame.thread, frame.id);
    frameByPublicId.set(id, frame);
  }

  const frames = pkg.disclosure.frames.map(row => {
    const frame = frameByPublicId.get(row.publicFrameId);
    expect(frame !== undefined, 'PROVENANCE_FRAME', 'public frame ' + row.publicFrameId + ' has no internal frame');
    return frameProof(capture, manifest, frame, grant, row);
  });

  const publicIndex = { frames: [], symbols: [] };
  for (const proof of frames) {
    publicIndex.frames.push({
      publicFrameId: proof.publicFrameId,
      pid: proof.internalFrame.pid,
      thread: proof.internalFrame.thread,
      frameId: proof.internalFrame.id
    });
    for (const symbol of proof.symbolTestimony) {
      publicIndex.symbols.push({
        publicSymbolId: symbol.publicSymbolId,
        internalKey: symbol.internalKey,
        imageId: symbol.image.id,
        imageName: symbol.image.name,
        buildId: symbol.image.buildId,
        offset: symbol.offset,
        name: symbol.name
      });
    }
  }

  return {
    format: 'venue-external-explain/1',
    grantId: grant.grantId,
    credentialId: grant.credentialId ?? null,
    scopeLabel: grant.label ?? null,
    reportSha256: packReport(reproduced).reportSha256,
    packageFingerprint: sha256(canonicalJson(signedBody(pkg))),
    inputs: reproduced.inputs,
    publicIndex,
    frames
  };
}

export async function explainExternalFiles(packagePath, capturePath, manifestPath, grantPath) {
  const [packageBytes, grantBytes, captureBytes, manifestBytes] = await Promise.all([
    readBounded(packagePath, MAX_EXTERNAL_BYTES),
    readBounded(grantPath, MAX_GRANT_BYTES),
    readBounded(capturePath, MAX_TRACE_BYTES),
    readBounded(manifestPath, MAX_MANIFEST_BYTES)
  ]);
  return explainExternalPackage(packageBytes, grantBytes, captureBytes, manifestBytes);
}
