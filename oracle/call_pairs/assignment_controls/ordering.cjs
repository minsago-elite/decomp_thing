'use strict';

const {VERSION, PHASES, equalRecord, hasKeys, isHex, requireControl, sha256} = require('./records.cjs');

const LANGUAGES = Object.freeze(['C', 'C++']);
const SCREEN_CAP = 96;
const PILOT_COUNT = 2;
const HOLDOUT_COUNT = 16;
const MINIMUM = PILOT_COUNT + HOLDOUT_COUNT;

function frame(...fields) {
  return Buffer.concat(fields.flatMap((field) => {
    if (typeof field === 'string') {
      requireControl(field.isWellFormed(), 'invalid-framed-text');
      field = Buffer.from(field, 'utf8');
    }
    requireControl(Buffer.isBuffer(field), 'invalid-framed-field');
    const length = Buffer.alloc(8);
    length.writeBigUInt64BE(BigInt(field.length));
    return [length, field];
  }));
}

function hashFields(...fields) {
  return sha256(frame(...fields));
}

function compareText(a, b) {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function identity(entry) {
  requireControl(hasKeys(entry, ['name', 'version', 'descriptor']) &&
    typeof entry.name === 'string' && /^(?:fixture-[a-z0-9-]+|a1|a2|b1|c1)$/u.test(entry.name) &&
    typeof entry.version === 'string' && entry.version.length > 0 && entry.version.isWellFormed() &&
    isHex(entry.descriptor, 32), 'invalid-synthetic-entry');
  return frame(entry.name, entry.version, entry.descriptor).toString('hex');
}

function family(members, language) {
  requireControl(LANGUAGES.includes(language) && Array.isArray(members) && members.length > 0, 'invalid-family');
  const byID = members.map(identity).sort();
  requireControl(new Set(byID).size === byID.length, 'duplicate-family-member');
  const id = hashFields('family-v1', ...byID.map((entry) => Buffer.from(entry, 'hex')));
  const sortedMembers = members.toSorted((a, b) => compareText(a.name, b.name) ||
    compareText(a.version, b.version) || compareText(a.descriptor, b.descriptor));
  return {id, language, members: sortedMembers, representative: identity(sortedMembers[0])};
}

function seedFor(phase, manifestSha256, mockRandomness) {
  requireControl(PHASES.includes(phase) && isHex(manifestSha256, 32) && isHex(mockRandomness, 32), 'invalid-seed');
  return hashFields(VERSION, phase, Buffer.from(manifestSha256, 'hex'), Buffer.from(mockRandomness, 'hex'));
}

function compareRanks(a, b) {
  // Lowercase hex preserves unsigned lexicographic byte order.
  return a.rank < b.rank ? -1 : a.rank > b.rank ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function rankByLanguage(rows, seed) {
  return Object.fromEntries(LANGUAGES.map((language) => {
    const rankings = rows.filter((row) => row.language === language).map(({id}) => ({
      id,
      rank: hashFields('rank-v1', Buffer.from(seed, 'hex'), language, Buffer.from(id, 'hex')),
    }));
    return [language, rankings.sort(compareRanks)];
  }));
}

function screenPlan(entries, rejections, seed) {
  requireControl(Array.isArray(entries) && Array.isArray(rejections), 'invalid-screen-input');
  const rows = entries.map((row) => {
    requireControl(hasKeys(row, ['name', 'version', 'descriptor', 'language']), 'invalid-screen-entry');
    const {language, ...entry} = row;
    requireControl(LANGUAGES.includes(language), 'invalid-language');
    return {id: identity(entry), language};
  });
  requireControl(new Set(rows.map(({id}) => id)).size === rows.length, 'duplicate-screen-entry');
  const ranked = rankByLanguage(rows, seed);
  const selectedIDs = new Set(LANGUAGES.flatMap((language) => ranked[language].slice(0, SCREEN_CAP).map(({id}) => id)));
  const rejected = new Map();
  for (const rejection of rejections) {
    requireControl(hasKeys(rejection, ['id', 'reason']) && selectedIDs.has(rejection.id) &&
      !rejected.has(rejection.id) && typeof rejection.reason === 'string' && rejection.reason.length > 0,
    'invalid-screen-rejection');
    rejected.set(rejection.id, rejection.reason);
  }
  for (const language of LANGUAGES) {
    ranked[language] = ranked[language].map((row, index) => ({
      ...row,
      slot: index < SCREEN_CAP ? index + 1 : null,
      outcome: rejected.has(row.id) ? 'rejected' : index < SCREEN_CAP ? 'admitted' : 'outside-cap',
      reason: rejected.get(row.id) ?? null,
    }));
  }
  return {seed, ranked};
}

function normalizeFamilies(input) {
  requireControl(Array.isArray(input), 'invalid-families');
  const families = input.map((group) => {
    requireControl(hasKeys(group, ['members', 'language']), 'invalid-family');
    return family(group.members, group.language);
  }).sort((a, b) => compareText(a.id, b.id));
  const memberIDs = families.flatMap(({members}) => members.map(identity));
  requireControl(new Set(memberIDs).size === memberIDs.length, 'overlapping-families');
  return families;
}

function pilotPlan(input, screen, seed) {
  const families = normalizeFamilies(input);
  const admitted = new Set(Object.values(screen.ranked).flat().filter((row) => row.outcome === 'admitted').map(({id}) => id));
  requireControl(families.every(({members}) => members.every((entry) => admitted.has(identity(entry)))),
    'unscreened-family-member');
  return familyPlan(families, seed, MINIMUM, PILOT_COUNT);
}

function remainingFamilies(pilot) {
  const pilotIDs = new Set(Object.values(pilot.selected).flat());
  return pilot.families.filter(({id}) => !pilotIDs.has(id));
}

function holdoutPlan(input, pilot, seed) {
  const families = normalizeFamilies(input);
  requireControl(equalRecord(families, remainingFamilies(pilot)), 'holdout-frame-changed');
  return familyPlan(families, seed, HOLDOUT_COUNT, HOLDOUT_COUNT);
}

function familyPlan(families, seed, minimum, count) {
  requireControl(LANGUAGES.every((language) => families.filter((family) => family.language === language).length >= minimum),
    'family-underfill');
  const ranked = rankByLanguage(families, seed);
  const selected = Object.fromEntries(LANGUAGES.map((language) => [
    language, ranked[language].slice(0, count).map(({id}) => id),
  ]));
  return {seed, families, ranked, selected};
}

function pilotExample() {
  const entry = (name) => ({name, version: '1.0', descriptor: '0'.repeat(64)});
  const families = {
    A: family([entry('a1'), entry('a2')], 'C').id,
    B: family([entry('b1')], 'C').id,
    C: family([entry('c1')], 'C').id,
  };
  const seed = seedFor('pilot', '00'.repeat(32), '01'.repeat(32));
  const ranked = rankByLanguage(Object.values(families).map((id) => ({id, language: 'C'})), seed).C;
  const names = new Map(Object.entries(families).map(([label, id]) => [id, label]));
  return {kind: 'published-mock-ordering-control', seed, ranked: ranked.map((row) => ({
    label: names.get(row.id), ...row,
  }))};
}

module.exports = {
  LANGUAGES, frame, identity, family, seedFor, compareRanks, screenPlan, pilotPlan, holdoutPlan,
  remainingFamilies, pilotExample,
};
