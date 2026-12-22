# Progress

Tracking file for repo tasks. Keep one section per task; tick checkboxes as work lands, and move closed tasks to [Done](#done) with a date.

## Current

- [ ] [#50] Normalize item formatting across README.md and lists/ — work done, pending manual close
  - [x] Sweep README.md and lists/*.md for items not matching `- [Name](url): Short description.` — audited 2026-12-18
  - [x] Fix truncated items (dangling colons, missing links/descriptions) — done in PRs #60/#61: 37 dash separators normalized to colon+space, 7 dangling colons removed, 7 bare URLs linked, 12 corrupt/zero-width chars removed, MD009/MD012/MD047 whitespace cleaned. ~1270 items without descriptions kept as-is by decision
  - [x] Normalize list markers and nesting (whitespace-only changes) — PR #64: `*`→`-` in 5 lists files, 1-space/stray indents fixed, orphaned and gap-indented sublists flattened
  - [x] Re-enable MD004/MD005/MD007 in `.markdownlint-cli2.jsonc` once conformant — done in PR #64; CI green at e120612
- [x] [#52] Open CONTRIBUTING section in Contents — created `CONTRIBUTING.md` (fixes broken intro link) + `## Contributing` section with TOC entry
- [ ] [#51] Split README.md into topic pages under lists/ — merged 2026-12-21 via PR #70
  - [x] Audit top-level sections and item counts — audited 2026-12-21: 2,437 items / ~3.4k lines. Split candidates by size: Platforms(520, Windows:361), Malware/RE(304), Vulns&Exploitation(227), Defense(254), Offensive(251), Threat Intel(153), Tools(153), Getting Started(127 — keep per issue), Detection(92), Misc(88), Forensics(77), Hardware/ICS(64), IR(54), Practice(41)
  - [x] Move largest sections to `lists/<topic>.md` — all 13 top-level sections split at once (incident-response, threat-intelligence, detection-monitoring, digital-forensics, malware-analysis, vulnerabilities-exploitation, offensive-security, platforms, hardware-ics-radio, defense-secure-development, tools, practice, miscellaneous); README 3.5k → 250 lines; Getting Started kept in README per issue
  - [x] Update Contents/TOC and Repository Files index — TOC trimmed to kept sections; Topic Lists index now lists all 26 pages
  - [x] Fix anchor links into README.md in the same PR — `[Cloudfail tool](#cloud)` (Tools) → `platforms.md#cloud`; relative links inside lists/ fixed (`lists/botnets.md` → `botnets.md` etc.)
  - [x] Fix markdownlint MD001/MD025 — added `# Title` H1 to the 13 new pages, normalized heading levels, fixed inherited `#######` headings (platforms.md Mimikatz, defense-secure-development.md REST); CI green at dfcd4e4
  - [ ] Close #51 — awaiting manual close by maintainer (gh PAT lacks issue-write scope)

## Backlog

- [x] Triage old issues/PRs (#17–#49) — done 2026-12-21: spam #21/#15 identified (await manual close), superseded lychee reports identified, PRs #66/#68 closed as self-promo on moved sections
- [x] Fix hard-dead links from report #69 — done 2026-12-21 via PR #71: 15 entries (404/410) replaced with verified Wayback snapshots or live URLs; soft failures (403/429/5xx) kept per #50 policy. #69 awaits manual close
- [x] Review all open PRs — done 2026-12-22 (all 10 targeted pre-split README and conflicted; each item live-checked + repo metadata checked before deciding):
  - ✅ Accepted & ported via PR #72: #39 (Stealer Fingerprints — Cystack, 26★), #34 (Whatoblock), #36 (Breach House + Have I Been Ransomed) → closed as completed
  - ❌ #17 KEV Deadline Planner — app + repo both 404 (dead)
  - ❌ #41 Dark Radar — 0★ repo, author account new w/ 89 repos 0 followers (unverifiable)
  - ❌ #49 Impostro — self-promo (product + 1★ repo created same day as PR)
  - ❌ #27 Spoof Me — ~6 users, anonymous author, marketing-heavy
  - ❌ #26 Opsis / #37 InboxShield — freemium/no-history; #37 pattern-matched #49 self-promo
  - ❌ #24 shadowban replacement — shorturl.at unverifiable + replacement lacks history
  - Result: 0 open PRs; accept bar = live URL + traceable link + some adoption/history
- [ ] Mark historical/stale items (2018–2021 conference slides, old news) as such

## Done

- [x] Close spam issues (#44, #43, #42) and report #47 — closed manually by owner 2026-12-18 (PAT lacks issue-write permission)

- [x] [#52] Open CONTRIBUTING section in Contents — closed manually by maintainer 2026-12-21

- [x] Triage "Dead external links report" issues (#47, #45, #40, #38, #32) and remove dead links — done 2026-12-18 in PRs #55/#56/#57: 506 dead entries removed (all re-verified locally; soft failures like 403/429 kept), 11 duplicates cleaned, full-repo sweep of 4,169 URLs confirms 2,372 live. Supersedes reports #32–#45; #47 can be closed manually.
- [x] Fix typos: "colletion" → "collection", "preperation" → "preparation" — done in PR #54 (also fixes #48, #46, #35)

[#50]: https://github.com/Spacial/awesome-csirt/issues/50
[#51]: https://github.com/Spacial/awesome-csirt/issues/51
[#52]: https://github.com/Spacial/awesome-csirt/issues/52
