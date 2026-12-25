# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| main    | :white_check_mark: |

## Reporting a Vulnerability

This project is a **local, loopback-only lab** running on a single workstation. It binds only to `127.0.0.1` and is not intended for production or network-exposed use.

If you discover a security issue (for example, a credential leak, hardcoded secret, or unsafe script behavior), please:

1. Open a GitHub Issue labeled `security`, or
2. Contact the repository owner directly.

**Do not** post credentials, API keys, passwords, or private keys in issues or pull requests. If you accidentally commit a secret, rotate it immediately and remove it from git history.

## Credentials in this repo

- `.env` is gitignored and must never be committed. Generate it locally with `scripts/setup/New-LabSecrets.ps1`.
- `docker/.env.example` and `.env.example` contain only placeholder values — no real secrets.
- The CI workflow includes a secrets scan via TruffleHog on every push and pull request.

## Lab posture

All components bind to loopback (`127.0.0.1`) only. There is no untrusted network path. See `docs/configuration.md` for documented deviations (TLS, password handling) and why they are lab-specific, not production patterns.
