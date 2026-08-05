# Contributing

Thank you for contributing to CTFd Insight.

## Principles

Contributions should preserve four properties:

1. **Offline-first** — analysis must not require network access.
2. **Privacy-conscious** — do not export or log raw flag values, participant PII, IP addresses, credentials or secrets.
3. **Transparent assessment** — findings should be explainable from measurable telemetry.
4. **Learning-oriented** — AI-aware recommendations should improve authentic technique execution rather than attempt unreliable AI detection.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m compileall -q src
pytest
```

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m compileall -q src
pytest
```

## Pull requests

Please include:

- the problem being solved;
- a test or synthetic fixture covering the change;
- any privacy/security implications;
- any change to analytics interpretation;
- updated documentation where appropriate.

## Test data

Never submit a real CTFd production backup.

Fixtures must contain fictional:

- team names;
- usernames;
- challenge names;
- flags;
- IP addresses;
- URLs;
- infrastructure identifiers.

Use reserved documentation address ranges and example domains where network values are needed.
