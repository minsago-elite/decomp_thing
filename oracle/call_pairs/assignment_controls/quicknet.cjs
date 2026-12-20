'use strict';

const {readFileSync, realpathSync} = require('node:fs');
const {createRequire} = require('node:module');
const {join, resolve} = require('node:path');
const {Rejection, requireControl, hasKeys, equalRecord, sha256, isHex} = require('./records.cjs');

const ROOT = resolve(__dirname, '../../..');
const DATA = join(ROOT, 'benchmarks/call-pairs/development/assignment-controls');
const DEPS = join(ROOT, 'build/assignment-deps');
const PIN = Object.freeze({
  clientVersion: '1.4.2',
  tarballSha256: '81de34afba38520b461152bf032cfb5139bb6ced205bf9f50bc8216fdc394eef',
  clientSha256: '45cb65d533cc7e8527e9bba92df875c066511c3d6286adc7fcb293f0d03c7566',
  chainSha256: '2234b07e594d8db9506626ada34de4aca12139cad883814ef20d9af2905c521f',
  exampleSha256: 'c4219f2c6e1bc0144cf6a32252a235487c403dbc8c9afc3b053c295a31f5c5b9',
});
const EXAMPLE_ROUND = 42;

function readPin(name, expectedHash) {
  const bytes = readFileSync(join(DATA, name));
  if (sha256(bytes) !== expectedHash) throw new Error('Pinned source bytes changed: ' + name);
  return bytes;
}

const chain = JSON.parse(readPin('quicknet-chain.json', PIN.chainSha256));
Object.freeze(chain.metadata);
const QUICKNET = Object.freeze(chain);

function exampleBytes() {
  return readPin('quicknet-round-42.json', PIN.exampleSha256);
}

function clientFromPinnedInstall() {
  const localRequire = createRequire(join(DEPS, 'package.json'));
  const entry = localRequire.resolve('drand-client');
  const expected = join(DEPS, 'node_modules/drand-client/build/cjs/index.cjs');
  if (entry !== expected || realpathSync(entry) !== expected || sha256(readFileSync(entry)) !== PIN.clientSha256) {
    throw new Error('Run npm ci with the pinned lock in build/assignment-deps');
  }
  const metadata = JSON.parse(readFileSync(join(DEPS, 'node_modules/drand-client/package.json')));
  if (metadata.version !== PIN.clientVersion) throw new Error('Unexpected drand-client version');
  return localRequire(entry);
}

// Test adapter over in-memory documentation inputs only. The CLI passes the
// pinned bytes; policy controls use their own simulated responses.
async function verifyExampleInput(chainInfo, response, expectedRound) {
  requireControl(Number.isSafeInteger(expectedRound) && expectedRound > 0, 'invalid-expected-round');
  requireControl(equalRecord(chainInfo, QUICKNET), 'wrong-chain');

  let requests = 0;
  const client = {
    options: Object.freeze({
      disableBeaconVerification: false,
      noCache: false,
      chainVerificationParams: Object.freeze({chainHash: QUICKNET.hash, publicKey: QUICKNET.public_key}),
    }),
    chain() {
      return {baseUrl: 'memory:quicknet-documentation', info: async () => QUICKNET};
    },
    async get(requestedRound) {
      requests += 1;
      if (requests !== 1 || requestedRound !== expectedRound) throw new Error('Unexpected round lookup');
      requireControl(response !== null && response !== undefined, 'example-unavailable');
      const fields = ['round', 'signature'];
      if (Object.hasOwn(response, 'randomness')) fields.push('randomness');
      requireControl(hasKeys(response, fields) && isHex(response.signature, 48), 'malformed-example');
      requireControl(response.round === requestedRound, 'wrong-round');

      // The v2 example omits this field. The v1-shaped API verifies it too.
      const randomness = sha256(Buffer.from(response.signature, 'hex'));
      requireControl(!fields.includes('randomness') || response.randomness === randomness, 'wrong-randomness');
      return {round: response.round, signature: response.signature, randomness};
    },
    async latest() {
      throw new Error('Latest lookup is outside this control');
    },
  };

  const {fetchBeacon} = clientFromPinnedInstall();
  let result;
  try {
    result = await fetchBeacon(client, expectedRound);
  } catch (error) {
    if (error instanceof Rejection) throw error;
    throw new Rejection('invalid-signature', {cause: error});
  }
  if (requests !== 1 || result.round !== expectedRound) throw new Error('Unexpected verifier behavior');
  return {round: result.round, randomness: result.randomness, requests};
}

async function checkPublishedExample() {
  const raw = exampleBytes();
  const parsed = JSON.parse(raw);
  const result = await verifyExampleInput(QUICKNET, parsed, EXAMPLE_ROUND);
  return {
    kind: 'verified-published-documentation-example',
    ...result,
    chainHash: QUICKNET.hash,
    signature: parsed.signature,
    originalBase64: raw.toString('base64'),
    pins: PIN,
  };
}

module.exports = {ROOT, DATA, QUICKNET, PIN, EXAMPLE_ROUND, exampleBytes, verifyExampleInput, checkPublishedExample};
