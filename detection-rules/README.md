# Detection Rules

Sigma-format detection rules for the SIEM Log Monitoring & Threat Detection Lab.

## Layout

```
detection-rules/
  sysmon/          Rules based on Sysmon event logs (EventID 1, 3, 10, etc.)
  powershell/      Rules based on PowerShell event logs (EventID 4104, etc.)
  network/         Rules based on network connection events
```

## Rules

| Rule | File | MITRE Technique | Severity |
|------|------|-----------------|----------|
| PowerShell Encoded Command | `sysmon/powershell-encoded-command.yml` | T1059.001 | high |
| LSASS Process Access | `sysmon/lsass-access.yml` | T1003.001 | critical |
| Suspicious Child Process from Office | `sysmon/suspicious-child-process.yml` | T1566.001 | high |
| Suspicious PowerShell Module | `powershell/suspicious-module.yml` | T1059.001 | high |
| PowerShell Execution Policy Bypass | `powershell/bypass-execution-policy.yml` | T1059.001 | medium |
| Suspicious Outbound Connection | `network/suspicious-outbound.yml` | T1071 | medium |

## Usage

These rules are in [Sigma](https://github.com/SigmaHQ/sigma) format and can be:

1. **Converted to Elastic detection rules** using [sigmac](https://github.com/SigmaHQ/sigma/tree/master/tools/sigmac):
   ```powershell
   sigmac -t elastic -c elasticsearch.yml detection-rules/
   ```

2. **Imported into Kibana** via Stack Management → Rules → Import rule.

3. **Exported from an existing Elastic deployment** using `scripts/validation/Export-DetectionRules.ps1` and committed here for version control.

## Contributing

New rules should follow the Sigma schema and include:
- A unique `id` (UUID v4)
- MITRE ATT&CK technique tags (`attack.t####.###`)
- A clear `description` and `references`
- `falsepositives` and an appropriate `level` (low/medium/high/critical)
