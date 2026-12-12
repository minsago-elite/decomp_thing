import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { baselineFromPassingReport } from './web-scale-budgets.mjs';

assert.equal(process.argv.length, 3, 'Usage: node scripts/generate-web-scale-baseline.mjs path/to/report.json');
const document = JSON.parse(await readFile(new URL('../contracts/web/scale-budgets-v1.json', import.meta.url), 'utf8'));
const baseline = baselineFromPassingReport(await readFile(process.argv[2]), document);
console.log(JSON.stringify(baseline, null, 2));
