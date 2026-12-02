'use strict';
// npm run anonymize  -> rebuilds data/company_anon.db with k-anonymity and prints
// every step (DM, k, l, t) plus the final classes, so the output can go straight into the report.
const { openCompany } = require('../lib/db');
const { anonymize, saveAnonymized, ANON_PATH } = require('../lib/anonymize');
const { logEvent } = require('../lib/logger');

const report = anonymize(openCompany());
saveAnonymized(report);
logEvent('ANONYMIZE', { result: report.result.meets ? 'ok' : 'targets_not_met', detail: `${report.records} records, k=${report.result.k} l=${report.result.l} t=${report.result.t}` });

const T = report.targets;
console.log('Column types');
console.log('  Direct identifiers  : full name, national ID, phone, email -> removed');
console.log('  Quasi-identifiers   : age, gender (both read from the national ID), department -> generalized / suppressed');
console.log('  Sensitive attribute : salary band -> kept\n');
console.log(`Targets: k >= ${T.k}, l >= ${T.l}, t <= ${T.t}\n`);
console.table(report.steps.map(s => ({ Step: s.step, Change: s.change, Classes: s.classes, DM: s.dm, k: s.k, l: s.l, t: s.t, 'Targets met': s.meets ? 'YES' : 'no' })));
console.log('\nFinal equivalence classes');
console.table(report.classes.map(c => ({ Class: c.name, Age: c.age, Department: c.department, Gender: c.gender,
  Size: c.size, l: c.l, t: c.t, 'Homogeneity attack': c.homogeneous ? 'POSSIBLE' : 'no', 'Naive confidence': `${Math.round(c.naive * 100)}%` })));
const r = report.result;
console.log(`\nResult: k = ${r.k}, l = ${r.l}, t = ${r.t}, DM = ${r.dm} -> ${r.meets ? 'all targets met' : 'TARGETS NOT MET'}`);
console.log(`Saved ${report.records} anonymized records to ${ANON_PATH}`);
