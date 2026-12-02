'use strict';
// Policy 4: an ANONYMIZED copy of the employee records, made with k-anonymity.
// It can be used for analysis or shared (e.g. pay statistics) without exposing anyone.
//
// 1. Classify the columns
//      Direct identifiers  -> REMOVED     : full name, national ID, phone, email, row id
//      Quasi-identifiers   -> GENERALIZED / SUPPRESSED : age, gender, department
//         Age and gender come from the Egyptian national ID: digit 1 = century (2 = 1900s, 3 = 2000s),
//         digits 2-7 = birth date YYMMDD, digit 13 = gender (odd = male). So the national ID is a direct
//         identifier that ALSO leaks two quasi-identifiers.
//      Sensitive attribute -> KEPT        : salary band (Low < 20k, Medium 20k-34k, High 35k+)
// 2. Generalize step by step (fixed order) and after each step compute the
//    equivalence classes, k, the Discernibility Metric DM = sum of (class size)^2, l and t.
// 3. Stop at the first step where all targets hold: k >= K, l >= L, t <= T (config.js).
// 4. Report per class: size, l-diversity, t-closeness distance, homogeneity attack, naive confidence.
// 5. Save the result in a separate file, data/company_anon.db, sorted by class (row order reveals nothing).
const fs = require('fs');
const path = require('path');
const Database = require('./sqlite');
const cfg = require('../config');
const { DATA_DIR } = require('./db');

const ANON_PATH = path.join(DATA_DIR, 'company_anon.db');

const BANDS = ['Low (under 20k)', 'Medium (20k-34k)', 'High (35k+)'];
const salaryBand = s => (s < 20000 ? BANDS[0] : s < 35000 ? BANDS[1] : BANDS[2]);
const DEPT_GROUP = { Finance: 'Business', HR: 'Business', Sales: 'Business', Engineering: 'Technical', Operations: 'Technical' };
const range = (a, w) => { const lo = Math.floor(a / w) * w; return `${lo}-${lo + w - 1}`; };

// Each step is cumulative: [age level, department level, gender level]
const AGE = [a => String(a), a => range(a, 5), a => range(a, 10), () => '*'];
const DEPT = [d => d, d => DEPT_GROUP[d] || '*', () => '*'];
const GENDER = [g => g, () => '*'];
const STEPS = [
  { change: 'Original quasi-identifiers (direct identifiers removed)', lv: [0, 0, 0] },
  { change: 'Age generalized to 5-year ranges', lv: [1, 0, 0] },
  { change: 'Department generalized to Business / Technical', lv: [1, 1, 0] },
  { change: 'Age generalized to 10-year ranges', lv: [2, 1, 0] },
  { change: 'Gender suppressed (*)', lv: [2, 1, 1] },
  { change: 'Department suppressed (*)', lv: [2, 2, 1] },
  { change: 'Age suppressed (*)', lv: [3, 2, 1] },
];

// Age and gender from an Egyptian national ID (14 digits)
function fromNationalId(nid, today = new Date()) {
  const century = nid[0] === '3' ? 2000 : 1900;
  const year = century + Number(nid.slice(1, 3)), month = Number(nid.slice(3, 5)), day = Number(nid.slice(5, 7));
  let age = today.getFullYear() - year;
  if (today.getMonth() + 1 < month || (today.getMonth() + 1 === month && today.getDate() < day)) age--;
  return { age, gender: Number(nid[12]) % 2 ? 'M' : 'F' };
}

const share = (list, value) => list.filter(x => x === value).length / (list.length || 1);
// t-closeness distance: half the sum of |class share - whole-table share| over all bands
const distance = (cls, all) => BANDS.reduce((s, b) => s + Math.abs(share(cls, b) - share(all, b)), 0) / 2;
const round = (x, n = 3) => Math.round(x * 10 ** n) / 10 ** n;

function evaluate(people, lv) {
  const groups = new Map();
  for (const p of people) {
    const q = { age: AGE[lv[0]](p.age), department: DEPT[lv[1]](p.department), gender: GENDER[lv[2]](p.gender) };
    const key = `${q.age}|${q.department}|${q.gender}`;
    if (!groups.has(key)) groups.set(key, { ...q, members: [] });
    groups.get(key).members.push(p);
  }
  const allBands = people.map(p => p.band);
  const classes = [...groups.values()].map((g, i) => {
    const bands = g.members.map(m => m.band);
    const top = Math.max(...BANDS.map(b => bands.filter(x => x === b).length));
    const l = new Set(bands).size;
    return { name: `E${i + 1}`, age: g.age, department: g.department, gender: g.gender, size: bands.length,
      l, t: round(distance(bands, allBands)), homogeneous: l === 1, naive: round(top / bands.length), members: g.members };
  });
  const k = Math.min(...classes.map(c => c.size));
  const l = Math.min(...classes.map(c => c.l));
  const t = Math.max(...classes.map(c => c.t));
  const dm = classes.reduce((s, c) => s + c.size * c.size, 0);
  return { classes, k, l, t, dm, meets: k >= cfg.ANON_K && l >= cfg.ANON_L && t <= cfg.ANON_T };
}

function anonymize(companyDb, today = new Date()) {
  const people = companyDb.prepare('SELECT * FROM employees ORDER BY id').all().map(r => ({
    ...fromNationalId(r.national_id, today), department: r.department, band: salaryBand(r.salary),
  }));
  if (!people.length) throw new Error('No employee records to anonymize');
  const steps = [];
  let chosen = null;
  for (const [i, s] of STEPS.entries()) {
    const r = evaluate(people, s.lv);
    steps.push({ step: i, change: s.change, classes: r.classes.length, k: r.k, l: r.l, t: r.t, dm: r.dm, meets: r.meets });
    if (r.meets) { chosen = { step: i, ...r }; break; }
  }
  if (!chosen) {                                         // even full suppression could not meet l / t
    const last = STEPS.length - 1;
    chosen = { step: last, ...evaluate(people, STEPS[last].lv) };
  }
  const rows = chosen.classes.flatMap(c => c.members
    .map(m => ({ age_group: c.age, department: c.department, gender: c.gender, salary_band: m.band, class: c.name }))
    .sort((a, b) => BANDS.indexOf(a.salary_band) - BANDS.indexOf(b.salary_band)));
  return {
    created_at: new Date().toISOString(),
    records: people.length,
    targets: { k: cfg.ANON_K, l: cfg.ANON_L, t: cfg.ANON_T },
    result: { step: chosen.step, k: chosen.k, l: chosen.l, t: chosen.t, dm: chosen.dm, meets: chosen.meets },
    steps,
    classes: chosen.classes.map(({ members, ...c }) => c),
    rows,
  };
}

// Write the anonymized copy to its own database file (no direct identifiers inside at all).
function saveAnonymized(report) {
  fs.rmSync(ANON_PATH, { force: true });
  const db = new Database(ANON_PATH);
  db.exec(`CREATE TABLE employees_anon (age_group TEXT, department TEXT, gender TEXT, salary_band TEXT, class TEXT);
           CREATE TABLE report (json TEXT);`);
  const ins = db.prepare('INSERT INTO employees_anon VALUES (?, ?, ?, ?, ?)');
  db.transaction(() => {
    for (const r of report.rows) ins.run(r.age_group, r.department, r.gender, r.salary_band, r.class);
    db.prepare('INSERT INTO report VALUES (?)').run(JSON.stringify({ ...report, rows: undefined }));
  })();
  db.close();
}

function loadAnonymized() {
  if (!fs.existsSync(ANON_PATH)) return null;
  const db = new Database(ANON_PATH, { readonly: true });
  try {
    const report = JSON.parse(db.prepare('SELECT json FROM report').get().json);
    report.rows = db.prepare('SELECT * FROM employees_anon').all().map(r => ({ ...r }));
    return report;
  } finally { db.close(); }
}

module.exports = { anonymize, saveAnonymized, loadAnonymized, fromNationalId, ANON_PATH, BANDS };
