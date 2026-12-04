# NileTech: Data Breach Detection & Recovery

Data Privacy project, Group 32, Option 3. A small company web app that **detects** a brute-force breach in its logs, **mitigates** it, and **recovers** the damaged data from encrypted, verified backups.

Based on [singh-70-9-shreyansh/waf-bruteforce-detection](https://github.com/singh-70-9-shreyansh/waf-bruteforce-detection) (MIT, see `CREDITS.md`). We moved it from MySQL to SQLite and rewrote and extended it. The table below lists what changed.

## What to open first
| File | What it is |
| --- | --- |
| `report/NileTech_Group32_Report.pdf` | Final report, with the attack report in Appendix A |
| `report/NileTech_Group32_Presentation.pptx` | Presentation slides, with speaker notes |
| `RUNBOOK.docx` | One-page incident runbook |
| `POLICIES.docx` | Security policies |
| `BUILD_LOG.md` | Build log: who did what, key commands, test results |
| `report/evidence/` | Screenshots used in the report and the raw security log of the attack run |

## Requirements
- Node.js **22.13 or newer**, current LTS recommended (`node -v`). It uses Node's built-in SQLite, so there's nothing to compile and no database server to install.
- Python 3.8 or newer, standard library only (`python --version`)

## Quick start
```bash
npm install
npm run setup          # creates .env (random secrets), databases, demo users, 20 records, first backup
npm start              # http://localhost:3001
```

There is no sign-up page on purpose: like in a real company, accounts are created by the administrator, not by visitors. The demo accounts are the `USERS` list in `scripts/setup.js`; `npm run setup` and `npm run reset-demo` create them and print them in the terminal. Log in with the **username** (not an email).

| Username | Role | Password | Pages |
| --- | --- | --- | --- |
| secadmin | Security admin | `Nt!S0c-Adm1n#77` | Security dashboard, Anonymized data |
| hr.manager | HR (data owner) | `Summer@2026` (weak legacy password, the root cause) | HR records, Anonymized data |
| a.hassan | Employee | `Ah#91-Blue-Kite` | Employee home only |
| m.farouk, s.nabil, n.adel, k.samir | Employee | see `scripts/setup.js` | Employee home only |

To add an account, add a line to `USERS` in `scripts/setup.js` (the password must pass the password policy) and run `npm run reset-demo`.

All data is synthetic.

> If PowerShell says "running scripts is disabled", run this once, then answer `Y`:
> `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` (or use `npm.cmd`).

## Project structure
```
server.js                 Express app: login, roles, records API, SOC API, backup/restore API, live updates
config.js                 every threshold from the Policies doc (R1/R2/R3, block time, RTO/RPO, retention)
lib/sqlite.js             wrapper over Node's built-in SQLite (node:sqlite)
lib/db.js                 security.db (users, attempts, alerts) + company.db (Confidential records)
lib/detection.js          rules R1 brute force, R2 spray, R3 fails-then-success + mitigation
lib/backup.js             AES-256-GCM backups, SHA-256 manifest, offsite copy, retention, verified restore
lib/logger.js             JSON-lines security log (never logs passwords)
lib/passwords.js          password policy (length, classes, banned common words)
lib/anonymize.js          k-anonymity: anonymized copy data/company_anon.db, with k, l, t and DM
public/                   login, employee home, HR records, SOC dashboard, anonymized data page (HTML/CSS/JS)
scripts/anonymize.js      rebuilds the anonymized copy and prints every step as tables (for the report)
scripts/normal_traffic.js benign traffic generator
scripts/bruteforce.js     attack simulator (dictionary -> success -> exfiltrate -> delete)
scripts/backup.js         automated backup (cron / Task Scheduler)
scripts/restore.js        restore from the command line (same code as the dashboard button)
scripts/tamper_backup.js  corrupts a local backup to demo hash check + offsite fallback
detector/detect.py        Python log parser: R1-R4 alerts, incident summary, evaluation, threshold sweep
detector/generate_synthetic_logs.py  7-day synthetic dataset + ground truth
reports/log_profile.md    profile of the synthetic dataset
report/                   final report (PDF), slides, evidence screenshots and security log
```

## Live demo script (about 10 minutes, 6 scenes)
Open 3 terminals in VS Code (click **+** in the terminal panel; right-click a tab > Rename to call them **server**, **python**, **attack**). Open http://localhost:3001 in the browser and log in as `secadmin`. Click anywhere on the dashboard once so the browser allows the alarm sound.

### All the commands on one page
| When | Terminal | Command | What it does |
| --- | --- | --- | --- |
| Start | server | `npm run fresh` | Resets the demo (users, 20 records, fresh backup) and starts the website |
| Start | python | `npm run watch` | Starts the live Python detector |
| Scene 1 | attack | `npm run breach` | Normal traffic first (no alert), then the brute-force attack |
| Scene 2 | attack | `npm run tamper` | *(Optional)* damages the good backup, to show the offsite copy saves the restore |
| Scene 3 | server | Ctrl+C, then `npm run fresh` | Fresh start with protection ON |
| Scene 3 | attack | `npm run attack` | The same attack, now blocked and locked |
| Scene 4 | attack | `npm run spray` | Password spraying from a second attacker IP (rule R2) |
| Scene 5 | attack | `npm run accuracy` | Detector accuracy on 7 days of data and the threshold sweep |
| Scene 6 | attack | `npm run anonymize` | Anonymized copy, printed step by step |

If Ctrl+C asks **"Terminate batch job (Y/N)?"**, type `Y` and press Enter.

The dashboard reads top to bottom: a **status banner** (green / orange / flashing red), the **protection switch** with the rules in plain words, **four numbers**, the **4 incident-response steps**, then alerts, blocked IPs (with a live countdown), backups and login activity. Every block, alert and action also shows a pop-up in the bottom-right corner.

### Scene 1: the breach (protection OFF)
1. **server**: `npm run fresh`. **python**: `npm run watch`.
2. On the dashboard click **Turn protection OFF**.
3. **attack**: `npm run breach`. Normal users with typos come first, and no alert appears. Then the attack finds the password on try 8, copies all 20 records and deletes 8.
4. The banner turns **red: "BREACH - an attacker is logged in"** with a beep. Alerts R1 and R3 appear, and Python shows **R1, R3, R4**. Employee records drop from 20 to 12.

### Scene 2: incident response and recovery
Follow the 4 numbered steps on the dashboard:
1. **Step 1 - Contain the attacker.** Blocks the attacker IP for 1 hour and locks `hr.manager`, which logs the attacker out.
2. *(Optional)* **attack**: `npm run tamper`. It damages the local copy of the exact backup that step 2 will use.
3. **Step 2 - Restore.** The step says which backup is used (the newest one from *before* the attack) and why later ones are skipped. Each check is ticked off in plain words. If you ran `tamper`, it says the local copy was damaged, uses the offsite copy and repairs the local one. Records go back to 20, and the time is compared with the 15-minute RTO.
4. **Step 3 - Reset the hacked password.** `Summer@2027` is rejected by the password policy; `Gq#K8-Teal-Gate9` is accepted.
5. **Step 4 - Mark all alerts handled.** The banner returns to green "All clear".

### Scene 3: the same attack with protection ON
1. **server**: Ctrl+C (then `Y` if asked), then `npm run fresh`. Protection is ON again. While the server is stopped the dashboard says "Server not reachable", then it goes back to the sign-in page by itself, because a restart signs everyone out: log in as `secadmin` again. The **python** terminal keeps running; it notices the reset and starts fresh.
2. **attack**: `npm run attack`. A pop-up appears for each block (10 s, then 20 s, then 40 s), and the blocked-IP list counts down. When the right password finally arrives, R3 **refuses the login and locks the account**: the banner says "Break-in attempt stopped" and step 2 says no data was lost.
3. Reset the password in step 3 and close the incident in step 4.

### Scene 4: password spraying (rule R2)
**attack**: `npm run spray`. One common password is tried on 5 different accounts from a second attacker IP (198.51.100.23). The dashboard shows **Password spraying (R2)**, and Python shows R2 too. Mark it handled in step 4.

### Scene 5: detector accuracy on 7 days of data
**attack**: `npm run accuracy`. It creates 7 days of synthetic logs with a known answer key, checks the detector against it, and then tries thresholds 2 to 10. Threshold 5 is the lowest with **0 false positives**. The low-and-slow attacker (192.0.2.77) is missed on purpose; it is a known limitation to discuss.

### Scene 6: anonymized data (k-anonymity)
1. Click **Anonymized data** in the top bar of the dashboard (or of the HR page). The copy is always up to date: it is rebuilt automatically whenever the employee records change.
2. The page shows the three column types, every generalization/suppression step with its DM, k, l and t, and the final result: **k = 5, l = 3, t = 0.2, no homogeneity attack**.
3. *(Optional)* **attack**: `npm run anonymize` prints the same tables in the terminal.

## Anonymized data (k-anonymity)
An anonymized copy of the employee records for statistics or sharing, saved in its own file `data/company_anon.db`. It has no names, IDs, phones or emails, so if it leaks nobody can be picked out.

| Column type | Our columns | What happens |
| --- | --- | --- |
| Direct identifiers | name, national ID, phone, email | Removed |
| Quasi-identifiers | age, gender (read from the Egyptian national ID), department | Generalized / suppressed step by step |
| Sensitive attribute | salary band: Low (under 20k), Medium (20k-34k), High (35k+) | Kept |

Steps, in order: age to 5-year range, department to Business/Technical, age to 10-year range, gender suppressed, department suppressed, age suppressed. After each step the code computes the equivalence classes, k, DM (sum of class size squared), l-diversity and t-closeness (half the sum of the differences from the whole-table distribution). It stops at the first step that meets **k ≥ 3, l ≥ 2, t ≤ 0.25** (`ANON_K`, `ANON_L`, `ANON_T` in `config.js`). Each class also shows the homogeneity-attack check and the naive confidence. Rows are sorted by class, so their order says nothing about who they are. The copy is rebuilt automatically on server start, after any record is deleted, after a restore and by `npm run reset-demo`. Only HR and the security admin can open the page.

## Recovery techniques used (TA feedback)
| Technique | Where | What it proves |
| --- | --- | --- |
| Consistent hot snapshot (`VACUUM INTO`) | `lib/backup.js` | Backup can be taken while the app runs |
| AES-256-GCM encryption, key kept in `.env` | `lib/backup.js` | A stolen backup file leaks nothing; tampering is detected |
| SHA-256 manifest per backup | `*.db.enc.json` | Corrupted backups are rejected before use |
| 3-2-1 copies: live, local, read-only offsite | `backups/local`, `backups/offsite` | Restore survives loss or corruption of one copy |
| Hourly schedule + retention (24 local; offsite keeps 24 h, then newest per day for 7 days) | `server.js`, `scripts/backup.js` | RPO of 1 hour |
| Known-good point selection | `restorePlan()` | Never restores data the attacker already changed |
| Backups taken during an open attack are flagged and never used | `createBackup()`, `chooseKnownGood()` | A backup of damaged data can't be restored by mistake, even after the incident is closed |
| Self-repair of a damaged local copy from the offsite copy | `restoreBackup()` | One bad copy is fixed automatically, so the 3-2-1 protection is back in place |
| Separate security DB | `lib/db.js` | Restore never erases evidence or unlocks the attacker |
| Transactional restore + integrity_check + post-restore checksum | `restoreBackup()` | All-or-nothing, verified exact recovery |
| Fresh backup right after a successful restore | `/api/restore`, `scripts/restore.js` | A clean restore point exists immediately, without waiting an hour |
| Containment ends every session of the account; a password reset does too | `requireRole()`, `sessions_valid_after` | The attacker can't keep using an old session after the account is unlocked |
| Timed against RTO (15 min) | restore report | Recovery objective measured, not assumed |

## Changes from the original GitHub code
| Original | Now |
| --- | --- |
| MySQL | SQLite via Node's built-in `node:sqlite` (two DB files, no server, no native build) |
| Hard-coded `admin` / `Admin@123` | bcrypt-hashed users, 3 roles, least privilege |
| Logged every typed password to the console | Passwords never logged; structured JSON log instead |
| Dashboard used `innerHTML` with user data (XSS) | All text set with `textContent` |
| Fallback session secret `fallbacksecret` | Random secret in `.env`, server refuses to start without it |
| Only blocked IPs | R1 + R2 + R3 (fails-then-success) + manual containment |
| No data, no backup | Confidential records page, encrypted verified backup and restore |
| Anyone could clear logs/attempts | Evidence kept; only alerts can be acknowledged (logged) |

## Configuration
Every policy value lives in `config.js`, and any of them can be overridden in `.env`. The demo uses `BLOCK_BASE_MS=10000` (10 s) so the presentation doesn't wait minutes. The policy value is 60 s.
`SIMULATION_TRUST_XFF=true` lets the scripts pretend to be different IPs. It must be `false` on any real deployment.

## If something goes wrong
| Problem | Fix |
| --- | --- |
| Website does not open | The **server** terminal must show "NileTech app on http://localhost:3001". If not, run `npm start` |
| "Invalid username or password" for secadmin | Stop the server (Ctrl+C), then `npm run fresh` |
| Python shows nothing new | Ctrl+C in **python**, then `npm run watch` again |
| Attack says "blocked" / "locked" in Scene 1 | Protection is ON: click **Turn protection OFF**, Ctrl+C **server**, `npm run fresh`, and run `npm run breach` again |
| `hr.manager` can't log in with `Summer@2026` | After step 3 its password is the new one you set (e.g. `Gq#K8-Teal-Gate9`). `npm run fresh` brings back `Summer@2026` |
| Need to repeat the demo | Ctrl+C **server**, `npm run fresh`, log in again. The attack only finds `Summer@2026` after a fresh reset |
| "Port 3001 is already in use" | The server is already running in another terminal: use that one, or Ctrl+C there first |
| Dashboard says "Server not reachable" | The **server** terminal was stopped: run `npm start` there (keeps the data) or `npm run fresh` (starts over) |
| "Not allowed: this browser is now signed in as ..." | Only one account can be signed in per browser. Use a private (InPrivate) window for a second account, e.g. `hr.manager` |
| "Terminate batch job (Y/N)?" after Ctrl+C | Type `Y` and press Enter |
