'use strict';

const {
  PHASES, REVISION, Rejection, requireControl, hasKeys, canonical, equalRecord,
  base64, readCanonical, sha256, isHex, checkManifest,
} = require('./records.cjs');
const {QUICKNET} = require('./quicknet.cjs');
const {seedFor, screenPlan, pilotPlan, holdoutPlan} = require('./ordering.cjs');

const CONTEXT = Object.freeze({repository: 'fixture-owner/assignment-controls', repositoryId: '9100', issue: 1});
const PUBLISHER = 'fixture-publisher';
const WITNESS = 'fixture-independent-witness';
const POLICY = Object.freeze({
  screen: Object.freeze({kind: 'authored-policy', phase: 'screen', cap: 96}),
  pilot: Object.freeze({kind: 'authored-policy', phase: 'pilot', minimum: 18, perLanguage: 2}),
  holdout: Object.freeze({kind: 'authored-policy', phase: 'holdout', perLanguage: 16}),
});
const DAY = 86400;
const WEEK = 7 * DAY;

function timestamp(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function roundFor(createdAt) {
  requireControl(timestamp(createdAt), 'invalid-server-time');
  const genesis = BigInt(QUICKNET.genesis_time);
  const period = BigInt(QUICKNET.period);
  const delta = BigInt(createdAt) + BigInt(DAY) - genesis;
  requireControl(delta >= 0n, 'before-quicknet-schedule');
  const intervals = (delta + period - 1n) / period;
  const scheduledAt = genesis + intervals * period;
  const deadline = scheduledAt + BigInt(WEEK);
  requireControl(deadline <= BigInt(Number.MAX_SAFE_INTEGER), 'schedule-overflow');
  return {round: Number(1n + intervals), scheduledAt: Number(scheduledAt), deadline: Number(deadline)};
}

function commitmentBody(phase, manifestSha256) {
  return canonical({kind: 'authored-first-comment', phase, manifestSha256, registration: REVISION});
}

function advanceBody(phase, commentId, manifestSha256, schedule) {
  return canonical({
    kind: 'authored-advance-record', phase, commentId, manifestSha256, registration: REVISION,
    chainHash: QUICKNET.hash, round: schedule.round, scheduledAt: schedule.scheduledAt,
  });
}

function checkComment(comment) {
  requireControl(hasKeys(comment, ['context', 'commentId', 'author', 'createdAt', 'updatedAt', 'body', 'public']),
    'malformed-comment');
  requireControl(equalRecord(comment.context, CONTEXT) && comment.author === PUBLISHER && comment.public === true,
    'wrong-comment-context');
  requireControl(typeof comment.commentId === 'string' && /^[1-9][0-9]*$/u.test(comment.commentId), 'invalid-comment-id');
  requireControl(timestamp(comment.createdAt) && timestamp(comment.updatedAt) && comment.updatedAt >= comment.createdAt,
    'invalid-server-time');
  requireControl(comment.updatedAt === comment.createdAt, 'edited-comment');
}

function priorCommitments(history) {
  return history.filter(({outcome}) => outcome.status === 'simulated-consumed').map(({phase, outcome, evidence}) => ({
    phase, commentId: outcome.commentId, manifestSha256: outcome.manifestSha256, round: outcome.schedule.round,
    attemptSha256: sha256(Buffer.from(evidence, 'base64')),
  }));
}

function checkFirstComment(attempt, phase, digest, schedule) {
  const {original, current, witness} = attempt;
  requireControl(original.body === commitmentBody(phase, digest).toString('base64'), 'wrong-original-content');
  requireControl(Array.isArray(current), 'malformed-current-receipts');
  requireControl(current.length !== 0, 'deleted-comment');
  requireControl(current.length === 1, 'conflicting-comments');
  checkComment(current[0]);
  requireControl(equalRecord(original, current[0]), 'changed-comment');
  requireControl(hasKeys(witness, ['kind', 'witnessId', 'context', 'commentId', 'originalReceiptSha256', 'observedAt']),
    'missing-witness');
  requireControl(witness.kind === 'authored-witness' && witness.witnessId === WITNESS &&
    equalRecord(witness.context, CONTEXT) && witness.commentId === original.commentId &&
    witness.originalReceiptSha256 === sha256(canonical(original)), 'wrong-witness');
  requireControl(timestamp(witness.observedAt) && witness.observedAt >= original.createdAt &&
    witness.observedAt < schedule.scheduledAt, 'witness-outside-window');
}

function checkAdvance(advance, phase, original, digest, schedule) {
  requireControl(advance !== null, 'missing-advance-record');
  checkComment(advance);
  requireControl(advance.body === advanceBody(phase, original.commentId, digest, schedule).toString('base64'),
    'wrong-advance-record');
  requireControl(advance.createdAt >= original.createdAt && advance.createdAt < schedule.scheduledAt,
    'advance-outside-window');
}

function checkMockResponse(response, schedule) {
  requireControl(response !== null, 'response-unavailable');
  requireControl(hasKeys(response, ['kind', 'chainHash', 'round', 'observedAt', 'randomness']), 'malformed-response');
  requireControl(response.chainHash === QUICKNET.hash, 'wrong-chain');
  requireControl(response.round === schedule.round, 'wrong-round');
  requireControl(timestamp(response.observedAt) && response.observedAt >= schedule.scheduledAt, 'response-too-early');
  requireControl(response.observedAt <= schedule.deadline, 'verification-deadline-missed');
  if (response.kind === 'simulated-abandonment') throw new Rejection('abandoned-assignment');
  if (response.kind === 'simulated-unavailable') throw new Rejection('response-unavailable');
  if (response.kind === 'simulated-invalid') throw new Rejection('invalid-response');
  requireControl(response.kind === 'simulated-verified' && isHex(response.randomness, 32), 'malformed-response');
  return response.randomness;
}

function readLedgerFile(files, path) {
  return readCanonical(base64(files[path], 'ledger-bytes'), 'invalid-ledger-content');
}

function evaluate(history, phase, raw) {
  requireControl(PHASES.includes(phase), 'unknown-phase');
  requireControl(!history.some((record) => record.phase === phase), 'phase-already-terminal');
  const prior = priorCommitments(history);
  requireControl(prior.length === PHASES.indexOf(phase), 'prior-phase-incomplete');

  const attempt = readCanonical(raw, 'malformed-attempt');
  requireControl(hasKeys(attempt, ['files', 'manifest', 'original', 'current', 'witness', 'advance', 'response',
    'screenRejections']), 'malformed-attempt');
  const digest = checkManifest(phase, prior, attempt.files, attempt.manifest);
  checkComment(attempt.original);
  const {original, advance, response} = attempt;
  const schedule = roundFor(original.createdAt);
  requireControl(!prior.some(({round}) => round === schedule.round || round === response?.round), 'round-already-used');
  const consumed = history.filter(({outcome}) => outcome.status === 'simulated-consumed').map(({outcome}) => outcome);
  const previous = consumed.at(-1);
  requireControl(!previous || original.createdAt >= previous.responseObservedAt, 'phase-before-prior-response');
  checkFirstComment(attempt, phase, digest, schedule);
  checkAdvance(advance, phase, original, digest, schedule);
  const priorIDs = new Set(consumed.flatMap(({commentId, advanceId}) => [commentId, advanceId]));
  requireControl(original.commentId !== advance.commentId && !priorIDs.has(original.commentId) &&
    !priorIDs.has(advance.commentId), 'comment-id-reused');
  requireControl(equalRecord(readLedgerFile(attempt.files, phase + '/policy.json'), POLICY[phase]), 'wrong-phase-policy');
  const randomness = checkMockResponse(response, schedule);
  const seed = seedFor(phase, digest, randomness);
  let plan;
  if (phase === 'screen') {
    plan = screenPlan(readLedgerFile(attempt.files, 'screen/entries.json'), attempt.screenRejections, seed);
  } else {
    requireControl(equalRecord(attempt.screenRejections, []), 'wrong-phase-screen-outcomes');
    const groups = readLedgerFile(attempt.files, phase + '/families.json');
    plan = phase === 'pilot' ? pilotPlan(groups, previous.plan, seed) : holdoutPlan(groups, previous.plan, seed);
  }
  return {
    status: 'simulated-consumed', manifestSha256: digest, schedule, commentId: original.commentId,
    advanceId: advance.commentId, responseObservedAt: response.observedAt, plan,
  };
}

function append(history, phase, bytes) {
  let outcome;
  try {
    outcome = evaluate(history, phase, bytes);
  } catch (error) {
    if (!(error instanceof Rejection)) throw error;
    outcome = {status: 'rejected', reason: error.code};
  }
  const record = {phase, evidence: bytes.toString('base64'), outcome};
  history.push(record);
  return record;
}

function createJournal() {
  const history = [];
  return {
    submit(phase, raw) {
      return structuredClone(append(history, phase, raw));
    },
    snapshot() {
      return structuredClone(history);
    },
  };
}

function recheck(snapshot) {
  const replayed = [];
  for (const {phase, evidence} of snapshot) {
    append(replayed, phase, base64(evidence, 'malformed-attempt-bytes'));
  }
  requireControl(equalRecord(snapshot, replayed), 'history-mismatch');
  return replayed;
}

module.exports = {
  CONTEXT, PUBLISHER, WITNESS, POLICY, roundFor, commitmentBody, advanceBody,
  priorCommitments, createJournal, recheck,
};
