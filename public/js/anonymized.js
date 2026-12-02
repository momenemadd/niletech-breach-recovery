'use strict';
// Anonymized data page: shows the k-anonymity result. The copy is rebuilt automatically by the server
// whenever the employee records change, so there is nothing to click here.
const $ = id => document.getElementById(id);
const pct = x => `${Math.round(x * 100)}%`;
const when = ms => new Date(ms).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });

function kpi(id, value, ok, sub) {
  $(id).querySelector('.value').textContent = value;
  $(id).querySelector('.sub').textContent = sub;
  $(id).classList.toggle('bad', !ok);
}

function show(r) {
  if (!r) {
    $('created').textContent = 'The anonymized copy is not available yet. It is created automatically when the server starts.';
    $('report').classList.add('hidden');
    return;
  }
  const t = r.targets, res = r.result;
  $('created').textContent = `Last updated: ${when(Date.parse(r.created_at))} · ${r.records} records · ` +
    (res.meets ? 'all targets met.' : 'targets NOT met, even with every quasi-identifier suppressed.') +
    ' This copy refreshes automatically whenever the employee records change.';
  $('report').classList.remove('hidden');

  const homog = r.classes.filter(c => c.homogeneous).length;
  const maxNaive = Math.max(...r.classes.map(c => c.naive));
  kpi('kK', `k = ${res.k}`, res.k >= t.k, `Target ≥ ${t.k}. Each person is indistinguishable from at least ${res.k - 1} others.`);
  kpi('kL', `l = ${res.l}`, res.l >= t.l, `Target ≥ ${t.l}. Every class contains at least ${res.l} different salary bands.`);
  kpi('kT', `t = ${res.t}`, res.t <= t.t, `Target ≤ ${t.t}. Each class's salary mix is close to the company-wide mix.`);
  kpi('kH', homog ? `${homog} class(es)` : 'None', homog === 0,
    homog ? `Highest naive confidence: ${pct(maxNaive)}.` : `No class shares a single salary band. Highest naive confidence: ${pct(maxNaive)}.`);

  $('stepsHint').textContent = 'Quasi-identifiers are generalized one step at a time. After each step, records with identical quasi-identifiers form an ' +
    'equivalence class and the result is measured. DM (Discernibility Metric) is the sum of each class size squared. ' +
    `The process stops at the first step that meets all targets (k ≥ ${t.k}, l ≥ ${t.l}, t ≤ ${t.t}).`;

  $('steps').replaceChildren(...r.steps.map(s => el('tr', { class: s.step === res.step ? 'chosen' : '' },
    el('td', {}, s.step), el('td', {}, s.change), el('td', { class: 'num' }, s.classes), el('td', { class: 'num' }, s.dm),
    el('td', { class: 'num' }, s.k), el('td', { class: 'num' }, s.l), el('td', { class: 'num' }, s.t),
    el('td', { class: s.meets ? 'st-success' : 'muted' }, s.meets ? 'Yes – selected' : 'No'))));

  $('classes').replaceChildren(...r.classes.map(c => el('tr', {},
    el('td', {}, c.name), el('td', {}, c.age), el('td', {}, c.department), el('td', {}, c.gender),
    el('td', { class: 'num' }, c.size), el('td', { class: 'num' }, c.l), el('td', { class: 'num' }, c.t),
    el('td', { class: c.homogeneous ? 'st-failed' : 'st-success' }, c.homogeneous ? 'Possible' : 'Not possible'),
    el('td', { class: 'num' }, pct(c.naive)))));

  $('count').textContent = `${r.rows.length} records · no names, IDs or contact details`;
  $('rows').replaceChildren(...r.rows.map(x => el('tr', {},
    el('td', {}, x.age_group), el('td', {}, x.department), el('td', {}, x.gender), el('td', {}, x.salary_band), el('td', {}, x.class))));
}

(async () => {
  try {
    const me = await api('GET', '/api/me');
    $('back').href = me.role === 'admin' ? '/dashboard.html' : '/records.html';
    $('back').textContent = me.role === 'admin' ? 'Back to dashboard' : 'Back to HR records';
  } catch {}
  show(await api('GET', '/api/anonymized'));
})();
