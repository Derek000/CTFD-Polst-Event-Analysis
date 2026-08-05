# Changelog

## 1.1.0 — 2026-08-05

### Added

- Explicit `--start`, `--end` and `--timezone` competition-window controls.
- Inclusive date-only end handling for full final event days.
- Analysis window and local first/last submission timestamps in JSON reports.
- Analysis-window disclosure in HTML and Markdown reports.
- Regression tests for event-window filtering.
- Schema-aware hint-cost calculation using `unlocks.target -> hints.id`.

### Clarified

- Static challenge, team and user records are not discarded by the telemetry window.
- Challenge publication time cannot always be inferred from a CTFd SQL backup.


## 1.0.0 — 2026-08-05

Initial public release.

### Added

- Offline parsing of CTFd MySQL/MariaDB SQL backups.
- HTML and Markdown reports generated from one analysis model.
- PNG charts, CSV analytics and JSON summary output.
- Challenge, category, team and event-activity metrics.
- Evidence-based lessons-learnt findings.
- AI-aware learning-resilience review.
- Privacy-conscious export boundaries.
- Synthetic demonstration dataset.
- Automated unit, privacy and end-to-end tests.
- GitHub Actions CI.
