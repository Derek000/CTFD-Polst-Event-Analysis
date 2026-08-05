# Publishing to GitHub

## Suggested repository

`ctfd-insight`

Suggested description:

> Privacy-conscious offline analytics, lessons learnt and AI-aware challenge-design assessment for CTFd SQL backups.

Suggested topics:

`ctfd`, `ctf`, `cybersecurity`, `capture-the-flag`, `security-education`, `analytics`, `python`

## Publish with Git

Create an empty public repository on GitHub, then from this directory run:

```bash
git init
git branch -M main
git add .
git commit -m "Initial public release of CTFd Insight"
git remote add origin https://github.com/YOUR-USERNAME/ctfd-insight.git
git push -u origin main
```

Before pushing, confirm:

```bash
git status
git ls-files
pytest -q
python -m compileall -q src
```

Do **not** add a real CTFd backup to the repository. The `.gitignore` blocks `*.sql` by default and explicitly permits only the synthetic demonstration fixture.

## Recommended GitHub settings

- Public repository
- Enable Issues
- Enable Discussions if you want challenge-design/community feedback
- Enable private vulnerability reporting
- Enable Dependabot security updates
- Require pull requests before merging to `main` if accepting external contributions
- Require the `CI / test` workflow before merge
- Enable secret scanning where available

## First release

After the first push, create GitHub Release `v1.1.0` using the notes in `CHANGELOG.md`.
