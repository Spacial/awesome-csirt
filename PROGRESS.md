# Progress

Tracking file for repo tasks. Keep one section per task; tick checkboxes as work lands, and move closed tasks to [Done](#done) with a date.

## Current

- [ ] [#50] Normalize item formatting across README.md and lists/
  - [ ] Sweep README.md and lists/*.md for items not matching `- [Name](url): Short description.`
  - [ ] Fix truncated items (dangling `:`, missing links/descriptions)
  - [ ] Normalize list markers and nesting (whitespace-only changes)
  - [ ] Re-enable MD004/MD005/MD007 in `.markdownlint-cli2.jsonc` once conformant
- [ ] [#51] Split README.md into topic pages under lists/
  - [ ] Audit top-level sections and item counts
  - [ ] Move largest sections to `lists/<topic>.md`, one per PR
  - [ ] Update Contents/TOC and Repository Files index
  - [ ] Fix anchor links into README.md in the same PR

## Backlog

- [x] ~~Fix typos: "colletion" → "collection", "preperation" → "preparation"~~ — done in PR #54 (also fixes #48, #46, #35)
- [ ] Mark historical/stale items (2018–2021 conference slides, old news) as such
- [ ] Triage open "Dead external links report" issues (#47, #45, #40, #38, #32) and remove dead links
- [ ] Close spam issues (#44, #43, #42)

## Done

_(none yet)_

[#50]: https://github.com/Spacial/awesome-csirt/issues/50
[#51]: https://github.com/Spacial/awesome-csirt/issues/51
