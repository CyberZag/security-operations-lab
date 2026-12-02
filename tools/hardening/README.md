# Lab hardening report

`Get-LabHardeningReport.ps1` reads the Windows host it runs on and returns Pass, Fail, Review, or Error for each check. It does not change the host.

```powershell
.\Get-LabHardeningReport.ps1 -OutputPath C:\Lab\hardening.json
```

Run it elevated. English `auditpol` output is what the audit check parses. On a domain member, `net accounts` may show the local policy rather than the domain GPO. The evidence text says so. Trust the GPO when they disagree, and record which one you read.

The lab targets, including minimum password length 14 and `LmCompatibilityLevel` 5, are this repo's baseline. Compare them with the CIS benchmark for the build you installed. A Pass is not that comparison.

Tests are in `tests/` and use Pester 5. They exercise the evaluation functions with fake inputs. They do not assert that a GitHub-hosted runner is hardened.
