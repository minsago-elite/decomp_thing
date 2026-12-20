'use strict';

const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {canonical, manifestFor, sha256} = require('./records.cjs');
const {DATA, QUICKNET} = require('./quicknet.cjs');
const {identity, LANGUAGES, seedFor, screenPlan, remainingFamilies} = require('./ordering.cjs');
const {CONTEXT, POLICY, PUBLISHER, WITNESS, commitmentBody, advanceBody, roundFor, priorCommitments,
  createJournal} = require('./ledger.cjs');

const SCENARIO = JSON.parse(readFileSync(join(DATA, 'authored-scenario.json')));
const asBase64 = (value) => canonical(value).toString('base64');

function syntheticEntries() {
  return LANGUAGES.flatMap((language, index) => Array.from({length: SCENARIO.entriesPerProvisionalLanguage}, (_, i) => ({
    name: 'fixture-' + ['c', 'cpp'][index] + '-' + String(i + 1).padStart(3, '0'),
    version: '1.0',
    descriptor: sha256(Buffer.from('authored descriptor ' + language + ' ' + (i + 1))),
    language,
  })));
}

function observation(phase, history, input, options = {}) {
  const createdAt = options.createdAt ?? SCENARIO.createdAt[phase];
  const dataName = phase === 'screen' ? 'entries' : 'families';
  const files = {
    [phase + '/' + dataName + '.json']: asBase64(input),
    [phase + '/policy.json']: asBase64(POLICY[phase]),
  };
  const manifest = manifestFor(phase, priorCommitments(history), files);
  const digest = sha256(manifest);
  const schedule = roundFor(createdAt);
  const phaseNumber = ['screen', 'pilot', 'holdout'].indexOf(phase) + 1;
  const commentId = String(9200 + phaseNumber * 10);
  const mockRandomness = SCENARIO.mockRandomnessByte[phase].repeat(32);
  const original = {
    context: CONTEXT, commentId, author: PUBLISHER, createdAt, updatedAt: createdAt, public: true,
    body: commitmentBody(phase, digest).toString('base64'),
  };
  const advanceAt = schedule.scheduledAt - 1;
  return {
    files,
    manifest: manifest.toString('base64'),
    original,
    current: [structuredClone(original)],
    witness: {
      kind: 'authored-witness', witnessId: WITNESS, context: CONTEXT, commentId,
      originalReceiptSha256: sha256(canonical(original)), observedAt: createdAt,
    },
    advance: {
      context: CONTEXT, commentId: String(Number(commentId) + 1), author: PUBLISHER, public: true,
      createdAt: advanceAt, updatedAt: advanceAt, body: advanceBody(phase, commentId, digest, schedule).toString('base64'),
    },
    response: {
      kind: 'simulated-verified', chainHash: QUICKNET.hash, round: schedule.round,
      observedAt: schedule.scheduledAt, randomness: mockRandomness,
    },
    screenRejections: [],
  };
}

function screenObservation(entries = syntheticEntries()) {
  const evidence = observation('screen', [], entries);
  const digest = sha256(Buffer.from(evidence.manifest, 'base64'));
  const seed = seedFor('screen', digest, evidence.response.randomness);
  const {ranked} = screenPlan(entries, [], seed);
  evidence.screenRejections = LANGUAGES.map((language) => ({
    id: ranked[language][0].id, reason: 'authored screening rejection',
  }));
  return evidence;
}

function pilotGroups(screen) {
  const entries = new Map(syntheticEntries().map(({language, ...member}) => [identity(member), member]));
  return LANGUAGES.flatMap((language) => {
    const admitted = screen.plan.ranked[language].filter(({outcome}) => outcome === 'admitted');
    return Array.from({length: SCENARIO.familiesPerFinalLanguage}, (_, i) => ({
      language,
      members: admitted.slice(i * SCENARIO.membersPerFamily, (i + 1) * SCENARIO.membersPerFamily)
        .map(({id}) => entries.get(id)),
    }));
  });
}

function holdoutGroups(pilot) {
  return remainingFamilies(pilot.plan).map(({language, members}) => ({language, members}));
}

function scenarioHistory() {
  const journal = createJournal();
  const screenInput = screenObservation();
  const screen = journal.submit('screen', canonical(screenInput)).outcome;
  const pilotInput = observation('pilot', journal.snapshot(), pilotGroups(screen));
  const pilot = journal.submit('pilot', canonical(pilotInput)).outcome;
  const holdoutInput = observation('holdout', journal.snapshot(), holdoutGroups(pilot));
  journal.submit('holdout', canonical(holdoutInput));
  journal.submit('holdout', canonical(holdoutInput));
  return journal.snapshot();
}

module.exports = {syntheticEntries, observation, screenObservation, pilotGroups, holdoutGroups, scenarioHistory};
