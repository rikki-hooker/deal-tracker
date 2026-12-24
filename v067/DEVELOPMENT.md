# V0.6.7 usability candidate — acceptance pending
Base: v0.6.6-mac-pilot at 76395f1659150b4fb05dadae8a722b805aaa5a98. Executable rollback: rollback-v0.6.4 at 57cc2f889e9c80c23597cebc82a606e54006cc66. Do not merge into main or deploy.

## Changes
- Standalone-only responsive dashboard, two-column wide layout and stacked narrow view. Separate sign-in from authenticated workspace, visible session/error state, keyboard entry, sign-out cleanup.
- Search, representation filter, chronological closing-date sort (unknown dates last), address sort, count, no-match and archive read-only indicators, close checklist control and non-duplicating audit panel.
- Retain all 64 fields, applicability rules, progress computation, archive/restore, existing server-authenticated endpoints and data persistence. No schema, dependency, authorization, FUB, spreadsheet or backup format changes. CSS served from dedicated V0.6.7 stylesheet.
- Explicit Mac start helper invokes the same reviewed local launch command with vetted Apple Silicon Homebrew paths; does not install, create, switch or start a global system database. Backup note is guidance only, not a scheduled backup or freshness check.

## Acceptance gate
Require successful full fictional-data security and regression CI on candidate commit, including existing actual-browser and isolated real PostgreSQL encrypted recovery, new auth presentation, filtering and responsive checks. Then manually test on Mac **separate checkout and separate newly initialized fictional cluster with unused ports**; never overwrite source or restored V0.6.4 data. Only after acceptance record verified job links and Mac results. The launch helper is Mac-only and requires manual Mac verification. No live data, remote or public hosting, purchases, hosted infrastructure, production deployment, integration changes or live OAuth. No credentials, screenshots or local databases in this public repository. No company handover or approval changes in this version.
