# CTFd Insight

Privacy-conscious, offline post-event analytics for [CTFd](https://ctfd.io/) SQL backups.

CTFd Insight turns a CTFd MySQL/MariaDB dump into a reusable lessons-learnt pack containing HTML, Markdown, charts, CSV datasets and machine-readable JSON.

It is designed for organisers and challenge authors who want to understand:

- participation and engagement;
- solve rates and challenge calibration;
- incorrect, partial and rate-limited submission patterns;
- hint usage;
- category balance and progression;
- challenge friction;
- AI-aware learning design;
- post-event improvement opportunities.

## Design principle

> **AI permitted; skill demonstration required.**

CTFd Insight does **not** attempt to detect whether a participant used AI. That would be unreliable and intrusive.

Instead, it evaluates whether challenge design appears to require observable technique execution, live interaction, artefact analysis, unique evidence or per-team state rather than allowing a static prompt to substitute for the intended skill.

## Privacy and security

The analyser is deliberately offline and does not need a database server or internet access.

It does **not** export:

- submitted flag values;
- participant email addresses;
- IP addresses;
- password hashes;
- tokens;
- secrets;
- service credentials;
- application configuration values.

A raw CTFd backup can still contain all of the above. Treat source backups as sensitive and follow your organisation's retention and access-control requirements.

## Outputs

A normal run produces:

```text
analysis/
├── report.html
├── report.md
├── summary.json
├── charts/
│   ├── submission_outcomes.png
│   ├── category_solves.png
│   ├── challenge_solve_rate.png
│   ├── submission_friction.png
│   ├── activity_timeline.png
│   ├── team_solve_distribution.png
│   ├── ai_learning_resilience.png
│   └── difficulty_vs_friction.png
└── csv/
    ├── challenge_metrics.csv
    ├── category_metrics.csv
    ├── team_metrics_pseudonymous.csv
    ├── activity_timeline.csv
    └── findings.csv
```

## Installation

Python 3.10+ is recommended.

```bash
git clone https://github.com/YOUR-USERNAME/ctfd-insight.git
cd ctfd-insight

python -m venv .venv

# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1

pip install -e .
```

## Run

```bash
ctfd-insight /path/to/ctfd-backup.sql \
  -o analysis \
  --event-name "Example CTF 2027"
```

Or:

```bash
python -m ctfd_insight /path/to/ctfd-backup.sql \
  -o analysis \
  --event-name "Example CTF 2027"
```

No MySQL or MariaDB instance is required. The SQL dump is parsed directly.


## Competition window and timezone

For reused CTFd instances or backups that contain data outside the official competition, explicitly scope the analysis:

```bash
ctfd-insight /path/to/ctfd-backup.sql \
  -o analysis \
  --event-name "Example CTF 2027" \
  --start 2027-07-26 \
  --end 2027-07-27 \
  --timezone Australia/Adelaide
```

`--start` is inclusive. If `--end` is a date only, the whole local calendar day is included. If `--end` includes a time, it is treated as an exclusive boundary.

The time filter applies to dated event telemetry such as submissions, solves, hint unlocks, awards and ratings. Team/user records are retained because pre-registration is legitimate, and challenge definitions are retained because CTFd backups do not always contain a reliable challenge publication timestamp.

The generated HTML, Markdown and JSON outputs record the analysis timezone and selected window.

## Try the synthetic example

The repository includes a deliberately fictional SQL fixture under `examples/`.

```bash
ctfd-insight examples/synthetic_ctfd.sql \
  -o demo-analysis \
  --event-name "Synthetic Demo CTF"
```

The example contains no real participant, event, flag or infrastructure data.

## Current assessments

CTFd Insight currently derives evidence-based findings from:

- challenge solve rate;
- teams attempting versus solving;
- incorrect submission percentage;
- partial submissions;
- rate-limited submissions;
- submissions per solve;
- hint availability and hint usage;
- zero-solve challenges;
- category-wide progression;
- participation conversion;
- challenge metadata;
- heuristic AI-learning resilience.

The assessment rules are intentionally transparent. They are not a machine-learning classifier and should be interpreted as review prompts rather than absolute judgements.

## AI-aware challenge design

CTFd Insight encourages challenge authors to make AI useful for learning without allowing it to become a substitute for the assessed skill.

Useful patterns include:

1. **Per-team inputs** — unique artefacts, packet captures, credentials, nonces, offsets or target state.
2. **Intermediate checkpoints** — validate observations before accepting the final action or flag.
3. **Dynamic services** — make the participant interact with a live target rather than a universal static prompt.
4. **Evidence tokens** — issue a token only after the intended interaction has occurred.
5. **Physical or protocol observations** — especially useful for RF, ICS, hardware and network challenges.
6. **Post-solve learning recap** — reinforce the technique after successful completion.
7. **Technique over trivia** — avoid obscure wording designed solely to frustrate AI systems.

## Caveats

The tool analyses what is present in the SQL backup. It cannot reliably determine:

- why a player abandoned a challenge;
- whether incorrect submissions represented exploration or confusion;
- whether a challenge was intentionally expert-only;
- whether a service outage affected solves;
- whether an individual participant used AI.

Those questions are better answered by combining telemetry with participant surveys, service monitoring and challenge-author observations.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please do not open public issues containing real CTF backups, participant data, credentials, flag values or infrastructure details.

See [SECURITY.md](SECURITY.md).

## Licence

MIT. See [LICENSE](LICENSE).

## Acknowledgement

CTFd Insight is an independent analytics utility intended to work with CTFd SQL exports. It is not affiliated with or endorsed by CTFd LLC.
