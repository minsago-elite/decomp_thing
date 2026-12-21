'use strict';

const {lstatSync, mkdirSync, realpathSync, writeFileSync} = require('node:fs');
const {join} = require('node:path');
const {canonical} = require('./records.cjs');
const {ROOT, checkPublishedExample} = require('./quicknet.cjs');
const {createJournal, recheck, roundFor} = require('./ledger.cjs');
const {pilotExample} = require('./ordering.cjs');
const {observation, screenObservation, scenarioHistory} = require('./scenario.cjs');

function failureControls() {
  const histories = {};
  const simple = {
    'altered-manifest': (input) => { input.manifest = Buffer.from('{}\n').toString('base64'); },
    'deleted-first-comment': (input) => { input.current = []; },
    'conflicting-first-comments': (input) => { input.current.push({...input.original, commentId: '9400'}); },
    'missing-witness': (input) => { input.witness = null; },
    'late-advance': (input) => {
      input.advance.createdAt = input.advance.updatedAt = roundFor(input.original.createdAt).scheduledAt;
    },
    'wrong-round': (input) => { input.response.round += 1; },
    'late-response': (input) => { input.response.observedAt = roundFor(input.original.createdAt).deadline + 1; },
    'invalid-evidence': (input) => { input.response.kind = 'simulated-invalid'; input.response.randomness = null; },
    'unavailable-evidence': (input) => {
      input.response.kind = 'simulated-unavailable';
      input.response.randomness = null;
      input.response.observedAt = roundFor(input.original.createdAt).deadline;
    },
    'abandoned-phase': (input) => { input.response.kind = 'simulated-abandonment'; input.response.randomness = null; },
  };
  for (const [name, change] of Object.entries(simple)) {
    const journal = createJournal();
    const original = screenObservation();
    const changed = structuredClone(original);
    change(changed);
    journal.submit('screen', canonical(changed));
    journal.submit('screen', canonical(original));
    histories[name] = recheck(journal.snapshot());
  }
  const reuse = createJournal();
  reuse.submit('screen', canonical(screenObservation()));
  const prior = reuse.snapshot();
  const pilot = observation('pilot', prior, [], {createdAt: prior[0].outcome.schedule.scheduledAt - 86400});
  reuse.submit('pilot', canonical(pilot));
  histories['round-reuse'] = recheck(reuse.snapshot());
  return histories;
}

async function main() {
  const argument = process.argv[2];
  if (process.argv.length !== 3 || !/^build\/[a-zA-Z0-9][a-zA-Z0-9_-]*$/u.test(argument) ||
      realpathSync('.') !== ROOT) {
    throw new Error('From the repository root, pass a fresh build/<directory>');
  }
  const build = join(ROOT, 'build');
  if (!lstatSync(build).isDirectory() || realpathSync(build) !== build) {
    throw new Error('build must be an ordinary directory in this checkout');
  }
  const evidence = {
    kind: 'offline-authored-assignment-controls',
    fixedExample: await checkPublishedExample(),
    orderingExample: pilotExample(),
    successfulHistory: recheck(scenarioHistory()),
    failureHistories: failureControls(),
  };
  const destination = join(ROOT, argument);
  mkdirSync(destination);
  writeFileSync(join(destination, 'report.json'), canonical(evidence), {flag: 'wx'});
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
