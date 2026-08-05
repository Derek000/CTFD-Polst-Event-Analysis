# Security Policy

## Sensitive data

A raw CTFd SQL backup may contain:

- password hashes;
- submitted flags;
- participant email addresses;
- IP addresses;
- API or service credentials;
- OAuth data;
- SMTP configuration;
- application secrets;
- challenge connection information.

Treat source dumps as sensitive operational data.

## Reporting a vulnerability

Please use GitHub private vulnerability reporting if enabled for the repository.

Do not include:

- real database backups;
- real credentials;
- participant PII;
- live challenge flags;
- private infrastructure details

in a public issue.

## Repository safety

The project `.gitignore` excludes common SQL backup extensions by default. The only SQL file intended for source control is the deliberately synthetic test fixture under `examples/`.

The application intentionally limits parsed tables and exported columns to reduce accidental disclosure. Contributors should maintain that boundary.
