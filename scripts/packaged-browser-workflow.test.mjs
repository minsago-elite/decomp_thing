import assert from 'node:assert/strict';
import test from 'node:test';
import { assertNoResultRevision, assertStorageRefusal } from './packaged-browser-workflow.mjs';

test('disk-full upload proof requires the API storage refusal rather than capacity copy', () => {
  assert.doesNotThrow(() => assertStorageRefusal({ status: 503, code: 'UPLOAD_STORAGE' }));
  for (const response of [undefined, { status: 503, code: 'UPLOAD_CAPACITY' }, { status: 201, code: 'UPLOAD_STORAGE' }]) {
    assert.throws(() => assertStorageRefusal(response), /storage refusal/);
  }
});

test('interrupted and disk-full attempts must durably record a null result revision', () => {
  for (const state of ['interrupted', 'failed']) {
    const attempt = { runId: 'run_fixture', state, resultRevisionId: null };
    assert.doesNotThrow(() => assertNoResultRevision(attempt, state, attempt.runId));
    for (const resultRevisionId of [undefined, 'revision_fixture']) {
      assert.throws(() => assertNoResultRevision({ ...attempt, resultRevisionId }, state, attempt.runId), /recorded a result revision/);
    }
    assert.throws(() => assertNoResultRevision({ ...attempt, runId: 'wrong' }, state, attempt.runId), /match the selected run/);
  }
});
