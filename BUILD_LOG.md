# Build log - Group 32 (5% of grade: setup notes, key commands/config, who did what)

Add a dated line each time someone works on the project. Keep it short and factual. Members and roles: Momen Emad (Incident lead), Zeyad Ahmed (Detection analyst), Youssef Ahmed (Recovery engineer), Mohamed Osama (Communications / DPO).

| Date | Member | What was done | Key commands / config |
| --- | --- | --- | --- |
| 2026-11-15 | All four | Chose base repo singh-70-9-shreyansh/waf-bruteforce-detection (MIT); gap analysis vs Option 3 brief | - |
| 2026-11-15 | Youssef Ahmed | Migrated MySQL -> SQLite (security.db + company.db); bcrypt users with 3 roles | `npm run setup` |
| 2026-11-15 | Zeyad Ahmed, Mohamed Osama | Fixed: plaintext password logging, dashboard XSS, hard-coded creds, fallback session secret | - |
| 2026-11-15 | Zeyad Ahmed | Rules R1/R2/R3 + protection mode ON/OFF; JSON-lines log `logs/auth.log` | `config.js` R1 5/5 min, R3 10 min |
| 2026-11-15 | Youssef Ahmed | Encrypted backup (AES-256-GCM), SHA-256 manifest, offsite copy, known-good restore | `npm run backup`, `npm run restore` |
| 2026-11-15 | Zeyad Ahmed | Traffic scripts + Python detector + 7-day synthetic dataset; threshold sweep -> 5 | `npm run attack`, `python detector/detect.py ... --sweep` |
| 2026-11-17 | Momen Emad | Security policies rewritten in plain language (POLICIES.docx) and the one-page incident runbook (RUNBOOK.docx): roles, communications plan, RTO/RPO, PDPL 72 h notice | - |
| 2026-12-02 | Mohamed Osama, Youssef Ahmed | Dashboard redesign: status banner, protection rules in plain words, 4-step incident response, block pop-ups + countdown, clearer backups table. Fixes: backups taken during an attack are never restored, fresh backup after each restore, damaged local copy repaired from offsite, password reset/lock ends all old sessions, reset-demo clears old backups | `npm run reset-demo`, end-to-end test of all scenes |
| 2026-12-02 | Youssef Ahmed | Anonymized copy with k-anonymity: direct identifiers removed; age/gender (from national ID) and department generalized/suppressed step by step with DM, k, l-diversity, t-closeness, homogeneity check and naive confidence; result k=5, l=3, t=0.2; rebuilt automatically when the records change | `npm run anonymize`, `ANON_K=3 ANON_L=2 ANON_T=0.25` in `config.js` |
| 2026-12-02 | Mohamed Osama, Zeyad Ahmed | Full project check: fixed password rule ("no part of the username" compared single letters such as "a"), spray demo now uses its own IP so R2 fires after the brute-force demo, employee home page checks locked/ended sessions, HR delete asks for confirmation, dashboard step texts follow the real state; anonymized page wording | all scenes re-run: access 14/14, breach+recovery 37/37, protection ON 13/13, anonymization 14/14 |
| 2026-12-02 | All four (run by Momen Emad) | Full dress rehearsal with npm in PowerShell (as in VS Code): Scenes 1-5, spray, tamper, restarts. Added: dashboard shows "Server not reachable" and returns to sign-in after a restart, clear message when the port is already in use, live Python detector starts fresh after reset-demo, dashboard refreshes every 10 s | `npm start`, `npm run attack`, `npm run tamper -- <file>` |
| 2026-12-03 | Mohamed Osama | Fixed finding F-08: when a second account signed in on the same browser, an open dashboard tab kept receiving live alerts. Signing in or out now ends the old session's live feed and the tab returns to sign-in; clear "one account per browser" message; reset box no longer autofills the admin password | `endLiveFeed()` in `server.js`; live-feed test 8/8 |
| 2026-12-03 | Zeyad Ahmed, Youssef Ahmed | One-word demo commands; `tamper` now picks the backup the restore will use by itself (no file name) | `npm run fresh`, `watch`, `breach`, `tamper`, `attack`, `spray`, `accuracy`, `anonymize` |
| 2026-12-03 | Momen Emad | Report (PDF, 1,740 words, Appendix A attack report with findings F-01 to F-08 rated with CVSS v3.1, real screenshots, runbook text in Appendix C) and 12-slide presentation; runbook and policies updated to the new commands and the one-account-per-browser rule | `report/` |
| 2026-12-03 | Mohamed Osama | Full retest on a separate test server (port 3002) using the new commands, plus a walk through all 4 dashboard steps in the browser | access 14/14, breach+recovery 38/38, protection ON 13/13, anonymization 14/14, live feed 8/8 |
|  |  |  |  |

## Test results to record before the demo
| Test | Expected | Result / date |
| --- | --- | --- |
| Normal traffic only | 0 R1/R3 alerts | Passed 2026-12-03 (`npm run breach` starts with normal users: typos, no alerts) |
| Attack, protection OFF | R1 -> R3 -> R4, records 20 -> 12 | Passed 2026-12-03 (password found on try 8, 20 -> 12; Python shows R1, R3, R4) |
| Restore known-good | 20 records, checksum match, time < 15 min | Passed 2026-12-03 (12 -> 20, checksum match, 0.02 s) |
| Tampered local backup | falls back to offsite copy | Passed 2026-12-03 (`npm run tamper` chose the known-good backup; offsite copy used, local copy repaired, 12 -> 20, about 20 ms) |
| Attack, protection ON | IP blocked, R3 locks account, no data touched | Passed 2026-12-03 (blocked 10/20/40 s, right password refused, account locked, 20 records untouched) |
| Password spray (R2) | R2 alert from the second attacker IP | Passed 2026-12-03 (`npm run spray` from 198.51.100.23: R2 on the dashboard and in Python) |
| Synthetic dataset | precision 1.0, recall 0.667 (slow attacker missed) | Passed 2026-12-03 (`npm run accuracy`: threshold 5 is the lowest with 0 false positives) |
| Anonymized copy | k >= 3, l >= 2, t <= 0.25, no names or IDs in the file | Passed 2026-12-03 (k=5, l=3, t=0.2, DM=250; only the 5 expected columns) |
| Access control | each role sees only its own pages and APIs | Passed 2026-12-03 (14/14) |
| Account switch in one browser (F-08) | old dashboard tab gets no more live data | Passed 2026-12-03 (8/8: feed ends on switch and on logout; HR session refused a feed) |
