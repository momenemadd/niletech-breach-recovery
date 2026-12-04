'use strict';
// Recovery-technique demo: corrupt ONE byte of the local copy of a backup, then restore.
// The SHA-256 check rejects the damaged local copy and the restore falls back to the read-only
// offsite copy (3-2-1 rule).
//   node scripts/tamper_backup.js            damage the backup the restore step will use (the known-good one)
//   node scripts/tamper_backup.js <file>     damage a specific backup
const fs = require('fs');
const path = require('path');
const backup = require('../lib/backup');
const { openSecurity } = require('../lib/db');

let file = process.argv[2];
if (!file) {                                          // same choice as the restore step on the dashboard
  const first = openSecurity().prepare("SELECT ts FROM alerts WHERE rule IN ('R1','R3') AND acknowledged = 0 ORDER BY ts ASC LIMIT 1").get();
  const chosen = first ? backup.chooseKnownGood(first.ts) : backup.chooseKnownGood();
  file = chosen && chosen.file;
}
if (!file) { console.error('No backups found'); process.exit(1); }
const p = path.join(backup.LOCAL_DIR, file);
if (!fs.existsSync(p)) { console.error(`No local copy of ${file}`); process.exit(1); }
const buf = fs.readFileSync(p);
const pos = Math.floor(buf.length / 2);
buf[pos] ^= 0xff;                                   // flip one byte (simulates ransomware/disk damage)
fs.writeFileSync(p, buf);
console.log(`Damaged the local copy of ${file} (flipped byte ${pos}).`);
const v = backup.verifyBackup(file);
console.log(`Fingerprint check now: local copy ${v.local === 'ok' ? 'OK' : 'DAMAGED'}, offsite copy ${v.offsite === 'ok' ? 'OK' : v.offsite}.`);
console.log('Next: click step 2 "Restore the backup" on the dashboard. It will use the offsite copy and repair the local one.');
