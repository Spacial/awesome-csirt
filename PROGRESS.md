# Progress

Tracking file for repo tasks. Keep one section per task; tick checkboxes as work lands, and move closed tasks to [Done](#done) with a date.

## Current

- [ ] [#50] Normalize item formatting across README.md and lists/
  - [x] Sweep README.md and lists/*.md for items not matching `- [Name](url): Short description.` — audited 2026-12-18
  - [x] Fix truncated items (dangling colons, missing links/descriptions) — done in PRs #60/#61: 37 dash separators normalized to colon+space, 7 dangling colons removed, 7 bare URLs linked, 12 corrupt/zero-width chars removed, MD009/MD012/MD047 whitespace cleaned. ~1270 items without descriptions kept as-is by decision
  - [x] Normalize list markers and nesting (whitespace-only changes) — PR #64: `*`→`-` in 5 lists files, 1-space/stray indents fixed, orphaned and gap-indented sublists flattened
  - [x] Re-enable MD004/MD005/MD007 in `.markdownlint-cli2.jsonc` once conformant — done in PR #64; CI green at e120612
  - [ ] Close #50 — awaiting manual close by maintainer (gh PAT lacks issue-write scope)
- [x] [#52] Open CONTRIBUTING section in Contents — created `CONTRIBUTING.md` (fixes broken intro link) + `## Contributing` section with TOC entry
- [ ] [#51] Split README.md into topic pages under lists/
  - [ ] Audit top-level sections and item counts
  - [ ] Move largest sections to `lists/<topic>.md`, one per PR
  - [ ] Update Contents/TOC and Repository Files index
  - [ ] Fix anchor links into README.md in the same PR

## Backlog

- [x] ~~Fix typos: "colletion" → "collection", "preperation" → "preparation"~~ — done in PR #54 (also fixes #48, #46, #35)
- [ ] Mark historical/stale items (2018–2021 conference slides, old news) as such

## Done

- [x] Close spam issues (#44, #43, #42) and report #47 — closed manually by owner 2026-12-18 (PAT lacks issue-write permission)

- [x] Triage "Dead external links report" issues (#47, #45, #40, #38, #32) and remove dead links — done 2026-12-18 in PRs #55/#56/#57: 506 dead entries removed (all re-verified locally; soft failures like 403/429 kept), 11 duplicates cleaned, full-repo sweep of 4,169 URLs confirms 2,372 live. Supersedes reports #32–#45; #47 can be closed manually.
- [x] Fix typos: "colletion" → "collection", "preperation" → "preparation" — done in PR #54 (also fixes #48, #46, #35)

[#50]: https://github.com/Spacial/awesome-csirt/issues/50
[#51]: https://github.com/Spacial/awesome-csirt/issues/51
[#52]: https://github.com/Spacial/awesome-csirt/issues/52
