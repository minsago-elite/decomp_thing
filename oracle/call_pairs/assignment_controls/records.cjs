'use strict';

const {createHash} = require('node:crypto');

const PHASES = Object.freeze(['screen', 'pilot', 'holdout']);
const VERSION = 'call-pair-corpus-v1';
const REVISION = '22733cafcf563bec93ad347a1f2793a07da3c49a';
const FILES = Object.freeze({
  screen: Object.freeze(['screen/entries.json', 'screen/policy.json']),
  pilot: Object.freeze(['pilot/families.json', 'pilot/policy.json']),
  holdout: Object.freeze(['holdout/families.json', 'holdout/policy.json']),
});

class Rejection extends Error {
  constructor(code, options) {
    super(code, options);
    this.code = code;
  }
}

function requireControl(condition, code) {
  if (!condition) throw new Rejection(code);
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype;
}

function hasKeys(value, keys) {
  return isRecord(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key));
}

function encode(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string' && value.isWellFormed()) return JSON.stringify(value);
  if (Number.isSafeInteger(value) && !Object.is(value, -0)) return String(value);
  if (Array.isArray(value)) {
    return '[' + Array.from(value, encode).join(',') + ']';
  }
  requireControl(isRecord(value), 'noncanonical-value');
  const keys = Object.keys(value).sort();
  requireControl(keys.every((key) => /^[\x20-\x7e]+$/u.test(key)), 'noncanonical-key');
  return '{' + keys.map((key) => JSON.stringify(key) + ':' + encode(value[key])).join(',') + '}';
}

function canonical(value) {
  return Buffer.from(encode(value) + '\n', 'utf8');
}

function equalRecord(a, b) {
  return canonical(a).equals(canonical(b));
}

function base64(value, code) {
  requireControl(typeof value === 'string', code);
  const bytes = Buffer.from(value, 'base64');
  requireControl(bytes.toString('base64') === value, code);
  return bytes;
}

function readCanonical(bytes, code) {
  try {
    const value = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
    requireControl(bytes.equals(canonical(value)), code);
    return value;
  } catch (error) {
    if (!(error instanceof SyntaxError || error instanceof TypeError || error instanceof Rejection)) throw error;
    throw new Rejection(code);
  }
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function isHex(value, byteCount) {
  return typeof value === 'string' && value.length === byteCount * 2 && /^[0-9a-f]+$/u.test(value);
}

// The fixture declares each phase's inventory independently of the received manifest.
function manifestFor(phase, prior, files) {
  requireControl(PHASES.includes(phase), 'unknown-phase');
  const paths = FILES[phase];
  requireControl(hasKeys(files, paths), 'ledger-inventory');
  const ledger = paths.map((path) => {
    const bytes = base64(files[path], 'ledger-bytes');
    return {path, bytes: bytes.length, sha256: sha256(bytes)};
  });
  return canonical({version: VERSION, registration: REVISION, phase, prior, ledger});
}

function checkManifest(phase, prior, files, manifestBase64) {
  const bytes = base64(manifestBase64, 'manifest-bytes');
  requireControl(bytes.equals(manifestFor(phase, prior, files)), 'manifest-mismatch');
  return sha256(bytes);
}

module.exports = {
  PHASES, VERSION, REVISION, FILES, Rejection, requireControl, hasKeys, canonical, equalRecord,
  base64, readCanonical, sha256, isHex, manifestFor, checkManifest,
};
