'use strict';

const assert = require('node:assert/strict');
const {test} = require('node:test');
const {canonical, sha256, manifestFor, REVISION} = require('../../oracle/call_pairs/assignment_controls/records.cjs');
const {
  QUICKNET, EXAMPLE_ROUND, exampleBytes, verifyExampleInput, checkPublishedExample,
} = require('../../oracle/call_pairs/assignment_controls/quicknet.cjs');
const {
  roundFor, createJournal, recheck, priorCommitments,
} = require('../../oracle/call_pairs/assignment_controls/ledger.cjs');
const {
  frame, identity, family, seedFor, compareRanks, screenPlan, pilotPlan, holdoutPlan, pilotExample,
} = require('../../oracle/call_pairs/assignment_controls/ordering.cjs');
const {
  syntheticEntries, screenObservation, observation, pilotGroups, holdoutGroups, scenarioHistory,
} = require('../../oracle/call_pairs/assignment_controls/scenario.cjs');

const GENESIS = 1692803367;
const base64 = (value) => canonical(value).toString('base64');
const workedInput = () => JSON.parse(exampleBytes());
const screenEntries = syntheticEntries();

function submit(journal, phase, input) {
  return journal.submit(phase, canonical(input)).outcome;
}

function rejectScreen(change, reason) {
  const journal = createJournal();
  const input = screenObservation();
  change(input);
  assert.deepEqual(submit(journal, 'screen', input), {status: 'rejected', reason});
  assert.equal(submit(journal, 'screen', screenObservation()).reason, 'phase-already-terminal');
  assert.deepEqual(recheck(journal.snapshot()), journal.snapshot());
}

function throughScreen() {
  const journal = createJournal();
  const screen = submit(journal, 'screen', screenObservation());
  assert.equal(screen.status, 'simulated-consumed');
  return {journal, screen};
}

test('verify the exact published, unmodified round 42 example using the released client', async () => {
  const published = await checkPublishedExample();
  assert.equal(published.kind, 'verified-published-documentation-example');
  assert.equal(published.round, 42);
  assert.equal(published.requests, 1);
  assert.equal(published.randomness, '8ada64bae5c6c0f5540a6a13af56e663240edfbd2c76ac6a8f27671eb7259ce3');
  assert.deepEqual(Buffer.from(published.originalBase64, 'base64'), exampleBytes());
  assert.deepEqual(Object.keys(workedInput()), ['round', 'signature']);
  assert.equal(published.pins.clientVersion, '1.4.2');
  const supplied = {...workedInput(), randomness: published.randomness};
  assert.equal((await verifyExampleInput(QUICKNET, supplied, EXAMPLE_ROUND)).randomness, published.randomness);
});

test('reject every changed descriptor field before the example can be used', async () => {
  for (const change of [
    {hash: '0'.repeat(64)}, {public_key: '0'.repeat(192)}, {schemeID: 'pedersen-bls-chained'},
    {period: 30}, {genesis_time: GENESIS + 3}, {groupHash: '0'.repeat(64)}, {metadata: {beaconID: 'default'}},
    {unexpected: true},
  ]) {
    await assert.rejects(verifyExampleInput({...QUICKNET, ...change}, workedInput(), 42), {code: 'wrong-chain'});
  }
});

test('reject mismatched and altered rounds, altered signatures and inconsistent derived randomness', async () => {
  await assert.rejects(verifyExampleInput(QUICKNET, workedInput(), 43), {code: 'wrong-round'});
  await assert.rejects(verifyExampleInput(QUICKNET, {...workedInput(), round: 43}, 43), {code: 'invalid-signature'});
  const signature = workedInput().signature.slice(0, -1) + 'b';
  await assert.rejects(verifyExampleInput(QUICKNET, {...workedInput(), signature}, 42), {code: 'invalid-signature'});
  await assert.rejects(verifyExampleInput(QUICKNET, {...workedInput(), randomness: '0'.repeat(64)}, 42),
    {code: 'wrong-randomness'});
});

test('reject unavailable and malformed example inputs and disallow implicit expected rounds', async () => {
  for (const expected of [undefined, 0, -1, 42.5, '42', Number.MAX_SAFE_INTEGER + 1]) {
    await assert.rejects(verifyExampleInput(QUICKNET, workedInput(), expected), {code: 'invalid-expected-round'});
  }
  for (const absent of [null, undefined]) {
    await assert.rejects(verifyExampleInput(QUICKNET, absent, 42), {code: 'example-unavailable'});
  }
  for (const malformed of [
    {round: 42, signature: 'abc'}, {round: 42}, [], {...workedInput(), signature: workedInput().signature.toUpperCase()},
    {...workedInput(), previous_signature: 'x'},
  ]) {
    await assert.rejects(verifyExampleInput(QUICKNET, malformed, 42), {code: 'malformed-example'});
  }
});

test('reproduce exact manifest bytes including UTF-8 byte counts, sorted paths and a final LF', () => {
  const files = {'screen/policy.json': 'eAo=', 'screen/entries.json': 'w6kK'};
  const expected = '{"ledger":[{"bytes":3,"path":"screen/entries.json","sha256":' +
    '"edd3a863872a04239eb29ad4bc12fc892b3d4ae57cc7e786a3697816f8e141c2"},' +
    '{"bytes":2,"path":"screen/policy.json","sha256":' +
    '"73cb3858a687a8494ca3323053016282f3dad39d42cf62ca4e79dda2aac7d9ac"}],' +
    '"phase":"screen","prior":[],"registration":"' + REVISION + '","version":"call-pair-corpus-v1"}\n';
  assert.equal(manifestFor('screen', [], files).toString(), expected);
});

test('reject mutated manifest headers, duplicate keys and paths, malformed encoding, and noncanonical bytes', () => {
  const encode = (value) => Buffer.from(value).toString('base64');
  const edit = (change) => (input) => {
    const parsed = JSON.parse(Buffer.from(input.manifest, 'base64'));
    change(parsed);
    input.manifest = base64(parsed);
  };
  for (const change of [
    edit((manifest) => { manifest.phase = 'pilot'; }),
    edit((manifest) => { manifest.version += 'x'; }),
    edit((manifest) => { manifest.registration = '0'.repeat(40); }),
    edit((manifest) => { manifest.prior = [{phase: 'holdout'}]; }),
    edit((manifest) => { manifest.ledger.reverse(); }),
    edit((manifest) => { manifest.ledger[1] = manifest.ledger[0]; }),
    edit((manifest) => { manifest.ledger[0].bytes += 1; }),
    edit((manifest) => { manifest.ledger[0].sha256 = '0'.repeat(64); }),
    (input) => { input.manifest = encode(Buffer.from(input.manifest, 'base64').toString().trimEnd()); },
    (input) => {
      input.manifest = encode(Buffer.from(input.manifest, 'base64').toString().replace(
        '"phase":"screen"', '"phase":"screen","phase":"screen"'));
    },
    (input) => { input.manifest = encode('{"ledger":[1.0]}\n'); },
    (input) => { input.manifest = Buffer.from([0xff, 0x0a]).toString('base64'); },
  ]) rejectScreen(change, 'manifest-mismatch');
  rejectScreen((input) => { input.manifest += ' '; }, 'manifest-bytes');
});

test('reject missing, extra, substituted, and changed ledger bytes', () => {
  rejectScreen((input) => { delete input.files['screen/entries.json']; }, 'ledger-inventory');
  rejectScreen((input) => { input.files['pilot/families.json'] = base64([]); }, 'ledger-inventory');
  rejectScreen((input) => {
    input.files['screen/entries.json'] = input.files['screen/policy.json'];
  }, 'manifest-mismatch');
  rejectScreen((input) => {
    const bytes = Buffer.from(input.files['screen/entries.json'], 'base64');
    const modified = bytes.toString().replace('fixture-c-001', 'fixture-c-999');
    assert.equal(Buffer.byteLength(modified), bytes.length);
    input.files['screen/entries.json'] = Buffer.from(modified).toString('base64');
  }, 'manifest-mismatch');
  rejectScreen((input) => { input.files['screen/policy.json'] = 'a?'; }, 'ledger-bytes');
});

test('round computations cover whole-second ceil boundaries and exact seven-day window start', () => {
  assert.deepEqual(roundFor(GENESIS), {
    round: 28801, scheduledAt: GENESIS + 86400, deadline: GENESIS + 8 * 86400,
  });
  for (const offset of [1, 2, 3]) {
    assert.equal(roundFor(GENESIS + offset).round, 28802);
    assert.equal(roundFor(GENESIS + offset).scheduledAt - (GENESIS + offset), 86403 - offset);
  }
  assert.equal(roundFor(GENESIS + 4).round, 28803);
  assert.throws(() => roundFor(GENESIS + 0.5), {code: 'invalid-server-time'});
  assert.throws(() => roundFor(Number.MAX_SAFE_INTEGER), {code: 'schedule-overflow'});
  assert.throws(() => roundFor(GENESIS - 86401), {code: 'before-quicknet-schedule'});
});

test('reject altered original/current comment, edit, deletion, conflicting identity and repository', () => {
  rejectScreen((input) => { input.original.body = base64({phase: 'pilot'}); }, 'wrong-original-content');
  rejectScreen((input) => { input.current[0].body = base64({phase: 'screen'}); }, 'changed-comment');
  rejectScreen((input) => { input.current[0].updatedAt += 1; }, 'edited-comment');
  rejectScreen((input) => { input.current = []; }, 'deleted-comment');
  rejectScreen((input) => { input.current.push({...input.original, commentId: '9700'}); }, 'conflicting-comments');
  rejectScreen((input) => { input.current[0].commentId = '9700'; }, 'changed-comment');
  rejectScreen((input) => { input.current[0].context = {...input.original.context, repositoryId: '9700'}; },
    'wrong-comment-context');
  rejectScreen((input) => { input.current[0].context = {...input.original.context, issue: 2}; }, 'wrong-comment-context');
  rejectScreen((input) => { input.original.createdAt = '1700000000'; }, 'invalid-server-time');
});

test('bind independent witness identity, repository, original server record, and observation time', () => {
  rejectScreen((input) => { input.witness = null; }, 'missing-witness');
  for (const changes of [
    {commentId: '9700'}, {originalReceiptSha256: '00'.repeat(32)}, {witnessId: 'fixture-publisher'},
    {context: {repository: 'fixture-owner/other'}},
  ]) {
    rejectScreen((input) => { Object.assign(input.witness, changes); }, 'wrong-witness');
  }
  rejectScreen((input) => { input.witness.observedAt -= 1; }, 'witness-outside-window');
  rejectScreen((input) => { input.witness.observedAt = roundFor(input.original.createdAt).scheduledAt; },
    'witness-outside-window');
});

test('require original public advance content with the exact round, identity and strict timing', () => {
  rejectScreen((input) => { input.advance = null; }, 'missing-advance-record');
  rejectScreen((input) => { input.advance.public = false; }, 'wrong-comment-context');
  rejectScreen((input) => { input.advance.commentId = input.original.commentId; }, 'comment-id-reused');
  rejectScreen((input) => {
    const record = JSON.parse(Buffer.from(input.advance.body, 'base64'));
    input.advance.body = base64({...record, round: record.round + 1});
  }, 'wrong-advance-record');
  rejectScreen((input) => {
    input.advance.createdAt = input.advance.updatedAt = input.original.createdAt - 1;
  }, 'advance-outside-window');
  rejectScreen((input) => {
    input.advance.createdAt = input.advance.updatedAt = roundFor(input.original.createdAt).scheduledAt;
  }, 'advance-outside-window');
  const journal = createJournal();
  const valid = screenObservation();
  valid.witness.observedAt = roundFor(valid.original.createdAt).scheduledAt - 1;
  valid.advance.createdAt = valid.advance.updatedAt = valid.original.createdAt;
  assert.equal(submit(journal, 'screen', valid).status, 'simulated-consumed');
});

test('accept response exactly at deadline; reject early, late, invalid, unavailable and abandoned evidence', () => {
  const input = screenObservation();
  input.response.observedAt = roundFor(input.original.createdAt).deadline;
  assert.equal(submit(createJournal(), 'screen', input).status, 'simulated-consumed');
  rejectScreen((value) => { value.response.observedAt -= 1; }, 'response-too-early');
  rejectScreen((value) => { value.response.observedAt = input.response.observedAt + 1; },
    'verification-deadline-missed');
  rejectScreen((value) => { value.response = null; }, 'response-unavailable');
  rejectScreen((value) => { value.response.round += 1; }, 'wrong-round');
  rejectScreen((value) => { value.response.chainHash = '00'.repeat(32); }, 'wrong-chain');
  rejectScreen((value) => { value.response.kind = 'verified-published-documentation-example'; }, 'malformed-response');
  rejectScreen((value) => { value.response.randomness = 'bad'; }, 'malformed-response');
  for (const [kind, reason] of [
    ['simulated-invalid', 'invalid-response'], ['simulated-unavailable', 'response-unavailable'],
    ['simulated-abandonment', 'abandoned-assignment'],
  ]) {
    rejectScreen((value) => { value.response.kind = kind; value.response.randomness = null; }, reason);
  }
});

test('retain even unreadable attempts while blocking retries and later phases', () => {
  const journal = createJournal();
  const malformed = Buffer.from('{"response":1.5,"response":null}\n');
  const attempt = journal.submit('screen', malformed);
  assert.equal(attempt.outcome.reason, 'malformed-attempt');
  assert.deepEqual(Buffer.from(attempt.evidence, 'base64'), malformed);
  assert.equal(submit(journal, 'screen', screenObservation()).reason, 'phase-already-terminal');
  assert.equal(submit(journal, 'pilot', observation('pilot', [], [])).reason, 'prior-phase-incomplete');
  assert.deepEqual(recheck(journal.snapshot()), journal.snapshot());
});

test('rechecking exact retained receipts reproduces results and cannot consume or replace an assignment', () => {
  const {journal, screen} = throughScreen();
  const original = journal.snapshot();
  assert.deepEqual(recheck(original), original);
  assert.deepEqual(journal.snapshot(), original);
  assert.equal(submit(journal, 'screen', screenObservation()).reason, 'phase-already-terminal');
  const altered = screenObservation();
  altered.original.commentId = '99999';
  assert.equal(submit(journal, 'screen', altered).reason, 'phase-already-terminal');
  assert.deepEqual(journal.snapshot()[0].outcome, screen);
  assert.equal(journal.snapshot().length, 3);
  const corrupt = journal.snapshot();
  corrupt[0].outcome.commentId = '1234';
  assert.throws(() => recheck(corrupt), {code: 'history-mismatch'});
  const reordered = journal.snapshot().reverse();
  assert.throws(() => recheck(reordered), {code: 'history-mismatch'});
});

test('reject out of order phases, prior substitutions, cross-phase comment and round reuse', () => {
  const empty = createJournal();
  assert.equal(submit(empty, 'holdout', observation('holdout', [], [])).reason, 'prior-phase-incomplete');
  const {journal, screen} = throughScreen();
  const groups = pilotGroups(screen);
  assert.equal(submit(journal, 'pilot', observation('pilot', [], groups)).reason, 'manifest-mismatch');
  const modifiedPrior = throughScreen();
  const modifiedInput = observation('pilot', modifiedPrior.journal.snapshot(), groups);
  const manifest = JSON.parse(Buffer.from(modifiedInput.manifest, 'base64'));
  manifest.prior[0].attemptSha256 = '00'.repeat(32);
  modifiedInput.manifest = base64(manifest);
  assert.equal(submit(modifiedPrior.journal, 'pilot', modifiedInput).reason, 'manifest-mismatch');

  const repeated = throughScreen();
  const oldRound = observation('pilot', repeated.journal.snapshot(), groups, {
    createdAt: screen.schedule.scheduledAt - 86400,
  });
  assert.equal(oldRound.response.round, screen.schedule.round);
  assert.equal(submit(repeated.journal, 'pilot', oldRound).reason, 'round-already-used');
  const reusedResponse = throughScreen();
  const newRound = observation('pilot', reusedResponse.journal.snapshot(), groups);
  newRound.response.round = screen.schedule.round;
  assert.equal(submit(reusedResponse.journal, 'pilot', newRound).reason, 'round-already-used');

  const chronology = throughScreen();
  const before = observation('pilot', chronology.journal.snapshot(), groups, {createdAt: screen.schedule.scheduledAt - 1});
  assert.equal(submit(chronology.journal, 'pilot', before).reason, 'phase-before-prior-response');

  const identityReuse = throughScreen();
  const newPhase = observation('pilot', identityReuse.journal.snapshot(), groups);
  newPhase.advance.commentId = identityReuse.screen.commentId;
  assert.equal(submit(identityReuse.journal, 'pilot', newPhase).reason, 'comment-id-reused');
});

test('a rejected pilot reserves its round even before the screen has run', () => {
  const screen = screenObservation();
  const early = observation('pilot', [], [], {createdAt: screen.original.createdAt});
  early.response = structuredClone(screen.response);
  const journal = createJournal();
  assert.equal(submit(journal, 'pilot', early).reason, 'prior-phase-incomplete');
  const rejected = journal.snapshot();
  assert.deepEqual(priorCommitments(rejected), []);
  assert.equal(submit(journal, 'screen', screen).reason, 'round-already-used');
  assert.equal(submit(journal, 'screen', screen).reason, 'phase-already-terminal');
  assert.deepEqual(journal.snapshot()[0], rejected[0]);
  assert.deepEqual(recheck(journal.snapshot()), journal.snapshot());

  const inconsistent = journal.snapshot();
  inconsistent[1].outcome = throughScreen().screen;
  assert.throws(() => recheck(inconsistent), {code: 'history-mismatch'});
});

test('recover individual round and receipt claims from rejected attempts', () => {
  const screen = screenObservation();
  const round = screen.response.round;
  const cases = [
    [{original: {createdAt: screen.original.createdAt}}, 'round-already-used'],
    [{response: {round}}, 'round-already-used'],
    [{advance: {body: screen.advance.body}}, 'round-already-used'],
    [{current: [{createdAt: screen.original.createdAt}]}, 'round-already-used'],
    [{advance: {body: base64({commentId: screen.original.commentId})}}, 'comment-id-reused'],
    [{original: {createdAt: Number.MAX_SAFE_INTEGER}, advance: {...screen.advance, body: 'broken'}}, 'comment-id-reused'],
    [{original: {commentId: screen.advance.commentId}}, 'comment-id-reused'],
    [{advance: {commentId: screen.original.commentId}}, 'comment-id-reused'],
    [{current: [null, {commentId: screen.original.commentId}]}, 'comment-id-reused'],
    [{witness: {commentId: screen.advance.commentId}}, 'comment-id-reused'],
  ];
  for (const [evidence, reason] of cases) {
    const journal = createJournal();
    assert.equal(submit(journal, 'holdout', evidence).reason, 'prior-phase-incomplete');
    assert.equal(submit(journal, 'screen', screen).reason, reason);
    assert.deepEqual(recheck(journal.snapshot()), journal.snapshot());
  }
});

test('an exact advance time reserves its round independently of the announced number', () => {
  const screen = screenObservation();
  const round = screen.response.round;
  const scheduledAt = GENESIS + (round - 1) * 3;
  for (const [claim, collision] of [
    [{scheduledAt}, true],
    [{scheduledAt, round: round + 1}, true],
    [{scheduledAt: scheduledAt + 3, round}, true],
    [{scheduledAt: scheduledAt - 3}, false],
    [{scheduledAt: scheduledAt - 1}, false],
    [{scheduledAt: scheduledAt + 1}, false],
    [{scheduledAt: GENESIS - 3}, false],
    [{scheduledAt: String(scheduledAt)}, false],
  ]) {
    const journal = createJournal();
    const early = {advance: {body: base64(claim)}};
    assert.equal(submit(journal, 'holdout', early).reason, 'prior-phase-incomplete');
    const result = submit(journal, 'screen', screen);
    if (collision) assert.deepEqual(result, {status: 'rejected', reason: 'round-already-used'});
    else assert.equal(result.status, 'simulated-consumed');
    assert.deepEqual(recheck(journal.snapshot()), journal.snapshot());
  }
});

test('an out-of-order holdout reserves the pilot round after a successful screen', () => {
  const {journal, screen} = throughScreen();
  const pilot = observation('pilot', journal.snapshot(), pilotGroups(screen));
  const holdout = observation('holdout', journal.snapshot(), []);
  holdout.response = structuredClone(pilot.response);
  assert.equal(submit(journal, 'holdout', holdout).reason, 'prior-phase-incomplete');
  assert.equal(submit(journal, 'pilot', pilot).reason, 'round-already-used');
  assert.deepEqual(priorCommitments(journal.snapshot()).map((row) => row.phase), ['screen']);
  assert.deepEqual(recheck(journal.snapshot()), journal.snapshot());
});

test('unrelated rejected evidence stays out of prior commitments and leaves a distinct round available', () => {
  const journal = createJournal();
  assert.equal(submit(journal, 'holdout', observation('holdout', [], [])).reason, 'prior-phase-incomplete');
  assert.equal(journal.submit('holdout', Buffer.from('unreadable')).outcome.reason, 'phase-already-terminal');
  const screen = submit(journal, 'screen', screenObservation());
  assert.equal(screen.status, 'simulated-consumed');
  assert.deepEqual(priorCommitments(journal.snapshot()).map((row) => row.phase), ['screen']);
  const pilot = observation('pilot', journal.snapshot(), pilotGroups(screen));
  assert.equal(submit(journal, 'pilot', pilot).status, 'simulated-consumed');
  assert.deepEqual(recheck(journal.snapshot()), journal.snapshot());
});

test('apply edit and deadline checks to later phases with otherwise valid prior commitments', () => {
  const pilotCase = throughScreen();
  const groups = pilotGroups(pilotCase.screen);
  const edited = observation('pilot', pilotCase.journal.snapshot(), groups);
  edited.current[0].updatedAt += 1;
  assert.equal(submit(pilotCase.journal, 'pilot', edited).reason, 'edited-comment');
  assert.equal(submit(pilotCase.journal, 'pilot', observation('pilot', pilotCase.journal.snapshot(), groups)).reason,
    'phase-already-terminal');

  const holdoutCase = throughScreen();
  const pilot = submit(holdoutCase.journal, 'pilot', observation('pilot', holdoutCase.journal.snapshot(), groups));
  const holdout = observation('holdout', holdoutCase.journal.snapshot(), holdoutGroups(pilot));
  holdout.response.observedAt = roundFor(holdout.original.createdAt).deadline + 1;
  assert.equal(submit(holdoutCase.journal, 'holdout', holdout).reason, 'verification-deadline-missed');
  assert.deepEqual(recheck(holdoutCase.journal.snapshot()), holdoutCase.journal.snapshot());
});

test('reproduce independent framing and pilot reference vectors and break ties by unsigned ID', () => {
  assert.equal(frame('é', Buffer.from([0, 255])).toString('hex'), '0000000000000002c3a9000000000000000200ff');
  const input = {name: 'a1', version: '1.0', descriptor: '00'.repeat(32)};
  assert.equal(identity(input), '000000000000000261310000000000000003312e300000000000000040' + '30'.repeat(64));
  assert.equal(family([input, {...input, name: 'a2'}], 'C').id,
    '9e861a9ecd1d4034c77ef0027f36e72b36928a899f5071a5a3f2f02870c5584f');
  const worked = pilotExample();
  assert.equal(worked.seed, '70865e8f8a13981cd9f25896e3f0ae3e99eccb2441d69523d71c39b4f3b32394');
  assert.deepEqual(worked.ranked.map(({label, rank}) => [label, rank.slice(0, 8)]),
    [['B', '69043635'], ['A', '88ecbd78'], ['C', 'd5550958']]);
  assert.deepEqual([{id: 'ff', rank: '01'}, {id: '00', rank: '01'}, {id: 'aa', rank: '00'}].sort(compareRanks)
    .map(({id}) => id), ['aa', '00', 'ff']);
  const seeds = ['screen', 'pilot', 'holdout'].map((phase) => seedFor(phase, '00'.repeat(32), '01'.repeat(32)));
  assert.equal(new Set(seeds).size, 3);
});

test('rank each language independently and keep each cap, including the consumed rejected slot', () => {
  const input = screenObservation();
  const seed = seedFor('screen', sha256(Buffer.from(input.manifest, 'base64')), input.response.randomness);
  const plans = screenPlan(screenEntries, input.screenRejections, seed);
  assert.deepEqual(screenPlan(screenEntries.toReversed(), input.screenRejections.toReversed(), seed), plans);
  for (const rows of Object.values(plans.ranked)) {
    assert.equal(rows.length, 98);
    assert.equal(rows[0].outcome, 'rejected');
    assert.equal(rows[0].slot, 1);
    assert.equal(rows[95].slot, 96);
    assert.equal(rows[96].slot, null);
    assert.equal(rows[96].outcome, 'outside-cap');
    assert.equal(rows.filter(({outcome}) => outcome === 'admitted').length, 95);
  }
  assert.equal(screenPlan(screenEntries.slice(0, 3), [], seed).ranked.C.length, 3);
  assert.throws(() => screenPlan([...screenEntries, {...screenEntries[0], language: 'C++'}], [], seed),
    {code: 'duplicate-screen-entry'});
  assert.throws(() => screenPlan(screenEntries, [{id: plans.ranked.C[96].id, reason: 'outside cap'}], seed),
    {code: 'invalid-screen-rejection'});
});

test('validate family representatives, order independence, duplicate members, and screened membership', () => {
  const {screen} = throughScreen();
  const groups = pilotGroups(screen);
  const seed = seedFor('pilot', '00'.repeat(32), '01'.repeat(32));
  const pilot = pilotPlan(groups, screen.plan, seed);
  const reversed = groups.toReversed().map(({members, language}) => ({language, members: members.toReversed()}));
  assert.deepEqual(pilotPlan(reversed, screen.plan, seed), pilot);
  const a = {...groups[0].members[0], name: 'fixture-aaa'};
  const z = {...a, name: 'fixture-z'};
  assert.equal(family([z, a], 'C').representative, identity(a));
  const rejectedID = screen.plan.ranked.C[0].id;
  const rejected = screenEntries.map(({language, ...member}) => member).find((member) => identity(member) === rejectedID);
  assert.throws(() => pilotPlan([{language: 'C', members: [rejected]}, ...groups], screen.plan, seed),
    {code: 'unscreened-family-member'});
  assert.throws(() => family([a, a], 'C'), {code: 'duplicate-family-member'});
  assert.throws(() => pilotPlan([{...groups[0], language: 'C++'}, ...groups], screen.plan, seed),
    {code: 'overlapping-families'});
});

test('stop on per-language underfill, allow the threshold, and reject a changed frozen holdout frame', () => {
  const {journal, screen} = throughScreen();
  const groups = pilotGroups(screen);
  const maximumC = groups.filter(({language}) => language === 'C').length;
  const underfilled = groups.slice(2);
  assert.equal(maximumC, 19);
  assert.equal(submit(journal, 'pilot', observation('pilot', journal.snapshot(), underfilled)).reason, 'family-underfill');
  assert.equal(submit(journal, 'pilot', observation('pilot', journal.snapshot(), groups)).reason, 'phase-already-terminal');
  const atThreshold = throughScreen();
  const pilot = submit(atThreshold.journal, 'pilot', observation('pilot', atThreshold.journal.snapshot(),
    groups.slice(1, -1)));
  assert.equal(pilot.status, 'simulated-consumed');
  assert.deepEqual(Object.values(pilot.plan.selected).map((rows) => rows.length), [2, 2]);
  const later = holdoutGroups(pilot);
  const holdout = holdoutPlan(later, pilot.plan, 'ab'.repeat(32));
  assert.deepEqual(Object.values(holdout.selected).map((rows) => rows.length), [16, 16]);
  assert.throws(() => holdoutPlan(later.slice(1), pilot.plan, 'ab'.repeat(32)), {code: 'holdout-frame-changed'});
});

test('validate all three phase inputs and exclude entire pilot families in both later ranks', () => {
  const history = scenarioHistory();
  assert.deepEqual(history.map(({outcome}) => outcome.status),
    ['simulated-consumed', 'simulated-consumed', 'simulated-consumed', 'rejected']);
  assert.deepEqual(recheck(history), history);
  const [screen, pilot, holdout] = history.map(({outcome}) => outcome);
  const chosen = new Set(Object.values(pilot.plan.selected).flat());
  const exposed = new Set(pilot.plan.families.filter(({id}) => chosen.has(id))
    .flatMap(({members}) => members.map(identity)));
  assert.equal(exposed.size, 8);
  assert.equal(holdout.plan.families.length, 34);
  assert(holdout.plan.families.every(({id, members}) =>
    !chosen.has(id) && members.every((member) => !exposed.has(identity(member)))));
  assert.deepEqual(Object.values(holdout.plan.ranked).map((rows) => rows.length), [17, 17]);
  assert.deepEqual(Object.values(holdout.plan.selected).map((rows) => rows.length), [16, 16]);
  assert.equal(new Set([screen.plan.seed, pilot.plan.seed, holdout.plan.seed]).size, 3);
  const [selectedGroup] = pilot.plan.families.filter(({id}) => chosen.has(id));
  const altered = [...holdoutGroups(pilot), {language: selectedGroup.language, members: [selectedGroup.members[1]]}];
  assert.throws(() => holdoutPlan(altered, pilot.plan, holdout.plan.seed), {code: 'holdout-frame-changed'});
});
