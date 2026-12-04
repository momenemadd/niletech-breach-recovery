'use strict';
// Security dashboard. Reads one "state" object pushed by the server (Socket.IO) and draws:
// status banner -> protection switch -> 4 numbers -> 4 incident-response steps -> alerts,
// blocked IPs, backups, activity. All text goes through el()/textContent (no innerHTML).
const $ = id => document.getElementById(id);
let state = null, chart = null, attackSeen = null, restored = null;

const RULE = { R1: 'Brute force', R2: 'Password spraying', R3: 'Break-in', R4: 'Data accessed' };
const RESULT = { failed: 'wrong password', success: 'logged in', blocked: 'refused - IP blocked',
  locked: 'refused - account locked', success_denied: 'right password, but refused (R3)' };
const WHY = { scheduled: 'Hourly (automatic)', manual: 'Manual (Back up now)', startup: 'Server start',
  'baseline (reset)': 'Demo reset', 'baseline (setup)': 'First setup', 'after restore': 'Right after a restore',
  cli: 'Manual (command line)' };

// Rebuild a container only when its data changed, so buttons are not replaced while you click them.
function draw(node, data, build) {
  const key = JSON.stringify(data);
  if (node.dataset.key === key) return;
  node.dataset.key = key;
  node.replaceChildren(...[].concat(build()));
}
const left = ms => { const s = Math.max(0, Math.ceil(ms / 1000)); return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`; };
const blockedNow = () => (state ? state.blocked.filter(b => b.unblock_at > Date.now()) : []);

// ---------- what is going on? ----------
function analyse(s) {
  const open = s.alerts.filter(a => !a.acknowledged);
  const r3 = open.find(a => a.rule === 'R3');
  const r1 = open.find(a => a.rule === 'R1');
  const r2 = open.find(a => a.rule === 'R2');
  // R3 with protection ON = the login was refused (attempt stored as "success_denied")
  const denied = !!r3 && s.attempts.some(a => a.status === 'success_denied' && a.ip === r3.ip && Math.abs(a.ts - r3.ts) < 2000);
  const ipBlocked = ip => blockedNow().some(b => b.ip === ip);
  // contained = attacker IP blocked AND every session of the account ended after the break-in
  // (by the lock or by the later password reset)
  const contained = !!r3 && ipBlocked(r3.ip) && (s.sessions_cut[r3.username] || 0) >= r3.ts;
  // unlocking always sets a new password, so "not locked + sessions ended after the break-in" = password was reset
  const passwordReset = !!r3 && !s.locked.some(u => u.username === r3.username) && (s.sessions_cut[r3.username] || 0) >= r3.ts;
  return { open, r3, r1, r2, denied, contained, passwordReset, ipBlocked, dataOk: s.plan.data_matches_backup };
}

// ---------- full render (every server push) ----------
function render(s) {
  state = s;
  const t = s.thresholds, on = s.mode === 'on', x = analyse(s);
  if (s.plan.attack_started && s.plan.attack_started !== attackSeen) { attackSeen = s.plan.attack_started; clearRestoreReport(); }

  // protection
  $('modePill').textContent = on ? 'PROTECTION ON' : 'PROTECTION OFF';
  $('modePill').className = 'pill ' + (on ? 'on' : 'off');
  $('modeText').textContent = on ? 'Attacks are blocked automatically.'
    : 'Alerts only - attacks are NOT blocked. Used to demonstrate the breach.';
  $('btnMode').textContent = on ? 'Turn protection OFF' : 'Turn protection ON';
  draw($('rules'), [t, on], () => [
    el('li', {}, el('b', {}, 'R1 Brute force: '), `${t.r1} wrong passwords from one IP within ${t.r1_window_min} min. `,
      on ? `The IP is blocked for ${t.block_base_s} s, and the block doubles every time it happens again.` : 'Alert only, because protection is OFF.'),
    el('li', {}, el('b', {}, 'R2 Password spraying: '), `one IP tries ${t.r2} or more different usernames within ${t.r1_window_min} min. Alert only.`),
    el('li', {}, el('b', {}, 'R3 Break-in: '), `the correct password comes from that same IP within ${t.r3_window_min} min after R1. `,
      on ? 'The login is refused and the account is locked.' : 'The attacker gets in - follow the incident response steps.'),
  ]);

  // numbers
  const since = s.now - t.r1_window_min * 60000, perIp = {};
  const fails = s.attempts.filter(a => a.status === 'failed' && a.ts > since);
  fails.forEach(a => { perIp[a.ip] = (perIp[a.ip] || 0) + 1; });
  const [topIp, topN] = Object.entries(perIp).sort((a, b) => b[1] - a[1])[0] || ['', 0];
  kpi('kFailed', fails.length, topN >= t.r1, topN ? `most from one IP: ${topN} (${topIp}), limit ${t.r1}` : `limit: ${t.r1} from one IP`);
  const crit = x.open.filter(a => a.severity === 'Critical').length;
  kpi('kAlerts', x.open.length, crit > 0, crit ? `${crit} critical` : x.open.length ? 'see the Alerts list' : 'nothing to handle');
  const good = s.plan.chosen;
  kpi('kRecords', s.records, !x.dataOk && !!s.plan.attack_started,
    !good ? 'no backup yet' : x.dataOk ? 'same as the good backup' : `the good backup has ${good.records}`);

  renderSteps(s, x);
  renderAlerts(s.alerts);
  renderBackups(s);
  renderAttempts(s.attempts);
  renderChart(s.attempts, s.now);
  renderLive();
}
function kpi(id, v, bad, sub) {
  $(id).querySelector('.value').textContent = v;
  $(id).querySelector('.sub').textContent = sub || '';
  $(id).classList.toggle('bad', !!bad);
}

// ---------- every second: banner, blocked IPs, countdowns ----------
function renderLive() {
  if (!state) return;
  const s = state, t = s.thresholds, x = analyse(s), on = s.mode === 'on';
  const list = blockedNow();
  kpi('kBlocked', list.length, list.length > 0, list.length ? `next unblock in ${left(Math.min(...list.map(b => b.unblock_at)) - Date.now())}` : 'none');

  draw($('blocked'), list.map(b => [b.ip, b.reason, b.unblock_at]), () => list.length
    ? list.map(b => el('tr', {}, el('td', {}, b.ip), el('td', {}, b.reason),
        el('td', { class: 'countdown', 'data-until': b.unblock_at }, left(b.unblock_at - Date.now())),
        el('td', {}, el('button', { class: 'small secondary', onclick: () => api('POST', '/api/unblock', { ip: b.ip }) }, 'Unblock'))))
    : el('tr', {}, el('td', { colspan: 4, class: 'empty' }, 'No IP is blocked right now')));
  document.querySelectorAll('.countdown').forEach(c => { c.textContent = left(Number(c.dataset.until) - Date.now()); });

  // one-sentence status
  let level = 'ok', title = 'All clear', text = `No open alerts. Protection is ${on ? 'ON' : 'OFF'}.`;
  if (offline) {
    level = 'warn'; title = 'Server not reachable';
    text = 'The information below may be out of date. Is the server terminal still running? This page reconnects by itself.';
  } else if (s.maintenance) { level = 'warn'; title = 'Restoring data...'; text = 'The records page is paused for a moment while the backup is restored.'; }
  else if (x.r3 && !x.denied && !x.contained) {
    level = 'crit'; title = 'BREACH - an attacker is logged in';
    text = `The correct password for "${x.r3.username}" was used from ${x.r3.ip} right after a brute-force attack. Start with step 1 below.`;
  } else if (x.r3 && !x.denied) {
    const todo = [!x.dataOk && 2, s.locked.length && 3, 4].filter(Boolean);
    level = 'warn'; title = 'Attacker stopped - finish the recovery';
    text = `${x.r3.ip} is blocked and the attacker is logged out. Still to do: step ${todo.join(', ')}.`;
  } else if (x.r3) {
    level = 'warn'; title = 'Break-in attempt stopped';
    text = `${x.r3.ip} guessed the right password for "${x.r3.username}", but the login was refused and the account locked. No data was touched. ` +
      (s.locked.some(u => u.username === x.r3.username) ? 'Reset the password in step 3.' : 'Close the incident in step 4.');
  } else if (x.r1) {
    level = 'warn'; title = 'Brute-force attack detected';
    text = `${x.r1.ip} entered ${t.r1} or more wrong passwords. ` + (!on ? 'Protection is OFF, so this IP is NOT blocked.'
      : x.ipBlocked(x.r1.ip) ? 'The IP is blocked right now.' : 'Its last block has expired; it is blocked again if it keeps trying.');
  } else if (x.r2) {
    level = 'warn'; title = 'Password spraying detected';
    text = `${x.r2.ip} tried one password on many different accounts.`;
  } else if (s.locked.length) {
    level = 'warn'; title = `${s.locked.length} account(s) locked`; text = 'Set a new password in step 3 to unlock.';
  }
  $('banner').className = `banner ${level}`;
  $('bannerTitle').textContent = title;
  $('bannerText').textContent = text;
  document.title = level === 'crit' ? '(!) BREACH - NileTech' : 'NileTech - Security Dashboard';
}

// ---------- the 4 incident-response steps ----------
function setStep(id, status, label, data, build) {
  const li = $(id);
  li.className = status;                                  // todo | done | idle
  li.querySelector('.step-state').textContent = label;
  draw(li.querySelector('.step-body'), [status, data], build);
}
function renderSteps(s, x) {
  const active = x.open.length > 0 || s.locked.length > 0;
  $('incidentState').textContent = active ? 'Active incident - work through the steps in order' : 'No active incident. These steps are used after an attack.';
  $('incident').classList.toggle('active', active);

  // 1 contain
  if (x.r3 && x.contained) {
    setStep('step1', 'done', 'Done', [x.r3.ip, x.denied], () =>
      el('p', {}, `${x.r3.ip} is blocked for 1 hour and every session of "${x.r3.username}" was ended` +
        (x.denied ? ', so the attacker cannot try again.' : ', which logged the attacker out.')));
  } else if (x.r3) {
    const ip = x.r3.ip, user = x.r3.username;
    setStep('step1', 'todo', x.denied ? 'Recommended' : 'To do - urgent', [ip, user, x.denied, x.passwordReset], () => [
      el('p', {}, x.denied
        ? `${x.passwordReset ? 'The password has already been reset' : 'The account is already locked'}. Blocking ${ip} for 1 hour stops further attempts.`
        : `Blocks ${ip} for 1 hour and locks "${user}". The attacker is logged out immediately.`),
      el('button', { class: 'danger', onclick: () => api('POST', '/api/contain', { ip, username: user })
        .then(() => toast(`Attacker stopped: ${ip} blocked for 1 hour, "${user}" locked and logged out`, 'ok')) }, 'Contain the attacker')]);
  } else if (x.r1 || x.r2) {
    setStep('step1', 'idle', 'Not needed', [s.mode], () => el('p', {}, s.mode === 'on'
      ? 'Nobody got in. Protection blocks the IP automatically after each burst of wrong passwords.'
      : 'Nobody got in yet, but protection is OFF. Turn it ON to block the attacker.'));
  } else setStep('step1', 'idle', 'Nothing to do', [], () => el('p', { class: 'muted' }, 'No attacker to stop.'));

  // 2 restore
  const p = s.plan, b = p.chosen;
  if (!b) setStep('step2', 'todo', 'Problem', [], () => el('p', { class: 'err' }, p.why));
  else {
    const when = fmtDate(b.created_ms);
    const restoreBtn = (cls, text) => el('button', { class: cls, id: 'btnRestore', onclick: doRestore }, text);
    if (p.data_matches_backup) {
      const did = restored === b.file;
      setStep('step2', p.attack_started || did ? 'done' : 'idle', did ? 'Done' : p.attack_started ? 'No data lost' : 'Nothing to do', [b.file, did], () => [
        el('p', {}, did ? `Restored: the ${s.records} employee records are identical again to the backup from ${when}.`
          : `The ${s.records} employee records are identical to the good backup from ${when}. Nothing to restore.`),
        restoreBtn('small secondary', 'Restore anyway')]);
    } else {
      const skipped = (p.skipped || []).length;
      setStep('step2', p.attack_started ? 'todo' : 'idle', p.attack_started ? 'To do' : 'Data changed', [b.file, s.records, skipped, p.attack_started], () => [
        el('p', {}, el('b', {}, `Records now: ${s.records}. `),
          `The good backup from ${when} has ${b.records}.`,
          p.attack_started ? ` It is the newest backup taken before the attack started at ${fmtTime(Date.parse(p.attack_started))}.` : ''),
        skipped ? el('p', { class: 'muted' }, `${skipped} newer backup(s) are skipped: they were taken after the attack started and may contain the attacker's changes.`) : '',
        restoreBtn('danger', `Restore the backup from ${fmtTime(b.created_ms)}`)]);
    }
  }

  // 3 reset password (rebuilt only when the list of locked accounts changes, so typing is not interrupted)
  if (s.locked.length) {
    setStep('step3', 'todo', 'To do', s.locked, () => [
      el('p', { class: 'muted' }, 'Choose a new password: at least 10 characters with upper case, lower case, a number and a symbol, and no common words such as "summer".'),
      ...s.locked.map(u => {
        // "new-password": this is another user's new password, so the browser must not save or autofill it as the admin's login
        const input = el('input', { type: 'password', placeholder: `new password for ${u.username}`, autocomplete: 'new-password', name: `new-password-${u.username}` });
        const go = async () => {
          try { await api('POST', '/api/users/unlock', { username: u.username, newPassword: input.value }); toast(`"${u.username}" unlocked with a new password`, 'ok'); }
          catch (e) { toast(e.message, 'warn'); }
        };
        return el('div', { class: 'inline-form' }, el('span', { class: 'who' }, u.username), el('span', { class: 'muted' }, u.locked_reason || ''),
          input, el('button', { class: 'small', onclick: go }, 'Set new password & unlock'));
      })]);
  } else if (x.r3 && x.passwordReset) {
    setStep('step3', 'done', 'Done', [x.r3.username], () => el('p', {}, `"${x.r3.username}" has a new password and is unlocked.`));
  } else if (x.r3) {
    setStep('step3', 'todo', 'After step 1', [x.r3.username], () =>
      el('p', {}, `The attacker knows the password of "${x.r3.username}". Step 1 locks the account; then set a new password here.`));
  } else setStep('step3', 'idle', 'Nothing to do', [], () => el('p', { class: 'muted' }, 'No account is locked.'));

  // 4 close
  if (x.open.length) {
    setStep('step4', 'todo', 'To do', [x.open.length], () => [
      el('p', {}, `${x.open.length} alert(s) still open. Mark them handled once steps 1-3 are done. The next attack then starts a new incident.`),
      el('button', { class: 'secondary', onclick: () => api('POST', '/api/alerts/ack', { id: 'all' }).then(() => toast('Incident closed - all alerts handled', 'ok')) }, 'Mark all alerts handled')]);
  } else setStep('step4', s.alerts.length ? 'done' : 'idle', s.alerts.length ? 'Done' : 'Nothing to do', [s.alerts.length > 0], () =>
    el('p', { class: 'muted' }, s.alerts.length ? 'All alerts handled.' : 'No alerts.'));
}

async function doRestore() {
  const btn = $('btnRestore'); if (btn) btn.disabled = true;
  clearRestoreReport();
  $('restoreResult').textContent = 'Restoring...';
  try {
    const r = await api('POST', '/api/restore', {});
    showChecks(r.steps);
    $('restoreResult').textContent = `Recovered ${r.records} records in ${(r.duration_ms / 1000).toFixed(2)} s. Target: ${r.rto_ms / 60000} min - ${r.within_rto ? 'MET' : 'MISSED'}.`;
    $('restoreResult').className = 'result ' + (r.within_rto ? 'ok' : 'err');
    restored = r.file;
    if (state) renderSteps(state, analyse(state));
    toast(`Data restored: ${r.records} records are back`, 'ok');
  } catch (e) {
    showChecks((e.data && e.data.steps) || []);
    $('restoreResult').textContent = 'Restore failed: ' + e.message; $('restoreResult').className = 'result err';
  }
  if (btn) btn.disabled = false;
}
function showChecks(steps) { $('checks').replaceChildren(...steps.map(x => el('li', { class: x.ok ? 'ok' : 'warn' }, x.msg))); }
function clearRestoreReport() { restored = null; $('checks').replaceChildren(); $('restoreResult').textContent = ''; $('restoreResult').className = 'result'; }

// ---------- lists ----------
function renderAlerts(alerts) {
  draw($('alerts'), alerts.map(a => [a.id, a.acknowledged]), () => alerts.length
    ? alerts.map(a => el('div', { class: `alert ${a.severity}${a.acknowledged ? ' acked' : ''}` },
        el('div', { class: 'body' },
          el('div', { class: 'meta' }, el('span', { class: `sev ${a.severity}` }, `${RULE[a.rule] || a.rule} (${a.rule}) - ${a.severity}`), `   ${fmtTime(a.ts)}`),
          el('div', {}, a.message)),
        a.acknowledged ? el('span', { class: 'muted small-text' }, 'handled')
          : el('button', { class: 'small secondary', onclick: () => api('POST', '/api/alerts/ack', { id: a.id }) }, 'Handled')))
    : el('div', { class: 'empty' }, 'No alerts. Everything is quiet.'));
}
function renderBackups(s) {
  const p = s.plan, chosen = p.chosen && p.chosen.file, skipped = new Set(p.skipped || []);
  draw($('backups'), [s.backups, chosen, [...skipped], !!p.attack_started], () => s.backups.map(b => {
    const copy = (name, st) => el('span', { class: st === 'ok' ? 'st-success' : 'st-failed' },
      `${name} ${st === 'ok' ? 'OK' : st === 'missing' ? 'missing' : 'DAMAGED'}`);
    const use = b.file === chosen ? el('span', { class: 'tag good' }, p.attack_started ? 'Yes - last good one' : 'Yes - newest clean one')
      : skipped.has(b.file) ? el('span', { class: 'tag skip' }, b.during_attack ? 'No - taken during an attack' : 'No - taken after the attack')
      : el('span', { class: 'muted' }, b.created_ms > (p.chosen ? p.chosen.created_ms : 0) ? 'Clean (after the restore)' : 'Older');
    return el('tr', { class: b.file === chosen ? 'chosen' : '' },
      el('td', {}, fmtDate(b.created_ms)), el('td', {}, WHY[b.reason] || b.reason), el('td', { class: 'num' }, b.records),
      el('td', {}, copy('Local', b.check.local), ' · ', copy('Offsite', b.check.offsite)), el('td', {}, use));
  }));
}
function renderAttempts(list) {
  draw($('attempts'), list.length ? list[0].id : 0, () => list.map(a => el('tr', {},
    el('td', {}, fmtTime(a.ts)), el('td', {}, a.ip), el('td', {}, a.username), el('td', { class: 'st-' + a.status }, RESULT[a.status] || a.status))));
}
function renderChart(attempts, now) {
  const labels = [], failed = [], ok = [], refused = [];
  for (let i = 29; i >= 0; i--) {
    const start = now - (i + 1) * 60000, end = now - i * 60000;
    labels.push(new Date(end).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
    const inMin = attempts.filter(a => a.ts > start && a.ts <= end);
    failed.push(inMin.filter(a => a.status === 'failed').length);
    ok.push(inMin.filter(a => a.status === 'success').length);
    refused.push(inMin.filter(a => ['blocked', 'locked', 'success_denied'].includes(a.status)).length);
  }
  if (typeof Chart === 'undefined') return;
  const data = { labels, datasets: [
    { label: 'Wrong password', data: failed, backgroundColor: '#ef4444' },
    { label: 'Logged in', data: ok, backgroundColor: '#22c55e' },
    { label: 'Refused (blocked / locked)', data: refused, backgroundColor: '#f59e0b' },
  ] };
  if (!chart) {
    chart = new Chart($('chart'), { type: 'bar', data, options: {
      animation: false, maintainAspectRatio: false,
      scales: { x: { stacked: true, ticks: { color: '#8b98a5', maxTicksLimit: 10 }, grid: { display: false } },
                y: { stacked: true, beginAtZero: true, ticks: { color: '#8b98a5', precision: 0 }, grid: { color: '#263240' } } },
      plugins: { legend: { labels: { color: '#e6edf3' } } } } });
  } else { chart.data = data; chart.update(); }
}

// ---------- buttons ----------
$('btnBackup').addEventListener('click', async () => {
  try { const m = await api('POST', '/api/backup'); toast(`Backup taken: ${m.records} records, encrypted, with an offsite copy`, 'ok'); }
  catch (e) { toast(e.message, 'warn'); }
});
$('btnMode').addEventListener('click', async () => {
  const next = state && state.mode === 'on' ? 'off' : 'on';
  await api('POST', '/api/mode', { mode: next });
  toast(next === 'on' ? 'Protection is ON: attacks will be blocked' : 'Protection is OFF: attacks will only raise alerts', next === 'on' ? 'ok' : 'warn');
});
$('btnAckAll').addEventListener('click', () => api('POST', '/api/alerts/ack', { id: 'all' }));

// ---------- pop-ups + alarm sound ----------
function toast(text, level = 'crit', sticky = false) {
  const t = el('div', { class: `toast ${level}` }, el('div', { class: 'toast-text' }, text));
  t.append(el('button', { class: 'toast-x', title: 'Close', onclick: () => t.remove() }, 'x'));
  $('toasts').prepend(t);
  if (!sticky) setTimeout(() => t.remove(), 8000);
  while ($('toasts').children.length > 5) $('toasts').lastChild.remove();
}
// Browsers only allow sound after you click the page once, so the audio is unlocked on the first click.
let audio = null;
document.addEventListener('pointerdown', () => {
  try { audio = audio || new (window.AudioContext || window.webkitAudioContext)(); audio.resume(); } catch {}
}, { once: true });
function beep() {
  if (!audio) return;
  [0, 0.25, 0.5].forEach(t => {
    const o = audio.createOscillator(), g = audio.createGain();
    o.frequency.value = 880; o.connect(g); g.connect(audio.destination);
    g.gain.setValueAtTime(0.15, audio.currentTime + t); g.gain.setValueAtTime(0, audio.currentTime + t + 0.15);
    o.start(audio.currentTime + t); o.stop(audio.currentTime + t + 0.16);
  });
}

const socket = io();
socket.on('update', render);
// Server stopped (e.g. Ctrl+C before "npm run reset-demo"): say so instead of silently showing old data.
// After a restart the old login is gone, so the server refuses the reconnect -> go to the sign-in page.
let offline = false;
socket.on('disconnect', reason => {
  if (reason === 'io server disconnect') { location.href = '/'; return; }
  offline = true; renderLive();
});
socket.on('connect', () => { offline = false; renderLive(); });
socket.on('alert', a => {
  const text = `${RULE[a.rule] || a.rule} (${a.rule}): ${a.message}`;
  if (a.severity === 'Critical') { beep(); toast(text, 'crit', true); }
  else toast(text, 'warn');
});
socket.on('notice', n => toast(n.text, n.level || 'warn'));
setInterval(renderLive, 1000);
