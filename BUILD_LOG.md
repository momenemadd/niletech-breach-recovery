# Build log - Group 32 (5% of grade: setup notes, key commands/config, who did what)

Add a dated line each time someone works on the project. Keep it short and factual.

| Date | Member | What was done | Key commands / config |
| --- | --- | --- | --- |
| 2026-11-15 | Group | Chose base repo singh-70-9-shreyansh/waf-bruteforce-detection (MIT); gap analysis vs Option 3 brief | - |
| 2026-11-15 | Group | Migrated MySQL -> SQLite (security.db + company.db); bcrypt users with 3 roles | `npm run setup` |
| 2026-11-15 | Group | Fixed: plaintext password logging, dashboard XSS, hard-coded creds, fallback session secret | - |
| 2026-11-15 | Group | Rules R1/R2/R3 + protection mode ON/OFF; JSON-lines log `logs/auth.log` | `config.js` R1 5/5 min, R3 10 min |
| 2026-11-15 | Group | Encrypted backup (AES-256-GCM), SHA-256 manifest, offsite copy, known-good restore | `npm run backup`, `npm run restore` |
| 2026-11-15 | Group | Traffic scripts + Python detector + 7-day synthetic dataset; threshold sweep -> 5 | `npm run attack`, `python detector/detect.py ... --sweep` |
| 2026-12-02 | Group | Dashboard redesign: status banner, protection rules in plain words, 4-step incident response, block pop-ups + countdown, clearer backups table. Fixes: backups taken during an attack are never restored, fresh backup after each restore, damaged local copy repaired from offsite, password reset/lock ends all old sessions, reset-demo clears old backups | `npm run reset-demo`, end-to-end test of all scenes |
| 2026-12-02 | Group | Anonymized copy with k-anonymity: direct identifiers removed; age/gender (from national ID) and department generalized/suppressed step by step with DM, k, l-diversity, t-closeness, homogeneity check and naive confidence; result k=5, l=3, t=0.2; rebuilt automatically when the records change | `npm run anonymize`, `ANON_K=3 ANON_L=2 ANON_T=0.25` in `config.js` |
| 2026-12-02 | Group | Full project check: fixed password rule ("no part of the username" compared single letters such as "a"), spray demo now uses its own IP so R2 fires after the brute-force demo, employee home page checks locked/ended sessions, HR delete asks for confirmation, dashboard step texts follow the real state; anonymized page wording | all scenes re-run: access 14/14, breach+recovery 37/37, protection ON 13/13, anonymization 14/14 |
| 2026-12-02 | Group | Full dress rehearsal with npm in PowerShell (as in VS Code): Scenes 1-5, spray, tamper, restarts. Added: dashboard shows "Server not reachable" and returns to sign-in after a restart, clear message when the port is already in use, live Python detector starts fresh after reset-demo, dashboard refreshes every 10 s | `npm start`, `npm run attack`, `npm run tamper -- <file>` |
|  |  |  |  |

## Test results to record before the demo
| Test | Expected | Result / date |
| --- | --- | --- |
| Normal traffic only | 0 R1/R3 alerts | Passed 2026-12-02 (30 logins, 6 typos, no alerts) |
| Attack, protection OFF | R1 -> R3 -> R4, records 20 -> 12 | Passed 2026-11-15 (password found on try 8, 20 -> 12) |
| Restore known-good | 20 records, checksum match, time < 15 min | Passed 2026-11-15 (12 -> 20, checksum match, about 12 ms) |
| Tampered local backup | falls back to offsite copy | Passed 2026-12-02 (offsite copy used, local copy repaired, 12 -> 20, about 14 ms) |
| Attack, protection ON | IP blocked, R3 locks account, no data touched | Passed 2026-11-15 (blocked 10/20/40 s, then account locked) |
| Synthetic dataset | precision 1.0, recall 0.667 (slow attacker missed) | Passed 2026-11-15 |
| Anonymized copy | k >= 3, l >= 2, t <= 0.25, no names or IDs in the file | Passed 2026-12-02 (k=5, l=3, t=0.2; no identifying value found in data/company_anon.db) |
