# Automation

Three tools, all defensive, all safe to run outside the hypervisor.

| Tool | What it does | What it does not do |
| --- | --- | --- |
| `seclab-phish` | Scores an `.eml` file | Fetch links, open attachments, send mail |
| `seclab-triage` | Counts and groups an event export | Decide that an incident occurred |
| `seclab-ioc` | Classifies indicators and can query VirusTotal | Scan hosts, upload files, query private addresses |
| `Get-LabHardeningReport.ps1` | Reads Windows settings and compares them to the lab baseline | Change settings, certify CIS |

Install and test:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

On Windows, from the repo root:

```powershell
Invoke-ScriptAnalyzer -Path .\tools\hardening\Get-LabHardeningReport.ps1 -Settings .\tools\hardening\PSScriptAnalyzerSettings.psd1 -Severity Warning,Error
Invoke-Pester -Path .\tools\hardening\tests -CI
```

GitHub Actions runs both jobs. See `.github/workflows/ci.yml`. The Python job is ruff and pytest. The Windows job is PSScriptAnalyzer and Pester.

## Triage

Input is JSON, JSON Lines, or CSV with `timestamp`, `host`, `channel`, `event_id`, `user`, `src_ip`, and `message`. Extra fields are ignored. The summary counts what is in the file. The notice in the report says a heuristic match is not a confirmed incident. `samples/fixtures/events.jsonl` is a synthetic fixture for the unit test. Its counts are the length of that file.

```bash
seclab-triage samples/fixtures/events.jsonl --json /tmp/triage.json
seclab-triage export.jsonl --event-id 4625 --event-id 4771
```

I export from the SIEM, I run the tool, and I keep the export out of git unless I have read it.

## IOC enrichment

```bash
seclab-ioc samples/fixtures/indicators.txt --context samples/fixtures/context.json --json /tmp/ioc.json
```

`--lookup` uses `VT_API_KEY` from the environment. RFC 1918, RFC 5737, RFC 2606 names, and email addresses are not sent. The text report defangs values. JSON keeps the raw indicator so a later step can use it, which means I treat the JSON as sensitive lab data even when the indicators are private addresses.

A local context note such as "this is the Kali VM" stops me treating a lab address as an external case. It does not change the classification.

## Hardening report

```powershell
.\tools\hardening\Get-LabHardeningReport.ps1 -OutputPath C:\Lab\hardening.json
```

I run it elevated on `LAB-DC01` and `LAB-WS01`. Error means the command failed or the cmdlet does not exist. I do not convert Error to Pass. The targets are documented in the script and in the [hardening scenario](../scenarios/hardening-baseline.md).

## What I will not automate

I will not put a password spray, an exploit, or a "remediation" that flips security settings into this repository. The hardening script is a report. Changes are a snapshot and a deliberate edit.
