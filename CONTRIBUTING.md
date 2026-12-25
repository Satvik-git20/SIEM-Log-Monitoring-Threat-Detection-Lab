# Contributing

Thanks for your interest in the SIEM Log Monitoring & Threat Detection Lab! This is a local, loopback-only SIEM lab built on the Elastic Stack with Sysmon and PowerShell logging on a Windows endpoint.

## How to contribute

1. **Fork the repo** and create a feature branch from `main`.
2. **Make your changes** — scripts, docs, detection rules, or dashboards.
3. **Validate locally** — run `pwsh -File scripts/validation/Test-ElasticStackHealth.ps1` and ensure PSScriptAnalyzer reports no issues on any PowerShell scripts you touch.
4. **Open a pull request** describing what changed and why. Link any related issues.

## Coding standards

- PowerShell scripts must pass `Invoke-ScriptAnalyzer` (severity Warning and above).
- Keep secrets out of the repo: `.env` is gitignored; generate secrets with `scripts/setup/New-LabSecrets.ps1`.
- Do not commit credentials, tokens, API keys, or private keys.
- Follow the existing folder layout under `scripts/setup`, `scripts/validation`, and `scripts/troubleshooting`.

## Issues

Report bugs or feature requests via GitHub Issues. Include your Windows version, Elastic Stack version, and the relevant logs.

## License

By contributing, you agree that your contributions are licensed under the project's LICENSE.
