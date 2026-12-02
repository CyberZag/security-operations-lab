Lab environment. Isolated, not production. Authorized testing only.

# Security operations lab

This is an isolated virtual lab for log pipelines, detection rules, email-header analysis, host hardening, and incident handling. The network does not route to the home LAN. Exercises stay on systems I own.

Zagros Saeedi. CompTIA Security+, CySA+, Network+, Linux+, Cloud+, A+; Microsoft AZ-104. [cyberzag.github.io](https://cyberzag.github.io) · [LinkedIn](https://www.linkedin.com/in/zagros-saeedi-263638257). The lab is where I apply that material on systems I own.

Evidence in evidence/ is captured from my own runs; it is empty in git until added.

## Architecture

The lab network is `10.10.10.0/24`, host-only or internal, with no route to the home LAN. The only path toward the internet is an update proxy that stays powered off except during a maintenance window. Kali never gets that path.

This range is deliberately separate from the corp.contoso.local environment in my directory and warehouse labs. Attack tooling never shares a domain or network with the production-style design.

```mermaid
flowchart TB
  subgraph hyper [Lab hypervisor]
    nic["Host-only interface 10.10.10.1"]
    subgraph labnet ["10.10.10.0/24"]
      kali["LAB-KALI .10"]
      dc["LAB-DC01 .20"]
      ws["LAB-WS01 .30"]
      web["LAB-WEB01 .40"]
      vuln["LAB-VULN01 .50"]
      siem["LAB-SIEM01 .60"]
    end
    proxy["LAB-PROXY .254 off by default"]
  end
  outside["Home LAN and the internet"]
  kali --- nic
  dc --- nic
  ws --- nic
  web --- nic
  vuln --- nic
  siem --- nic
  proxy --- nic
  proxy -.->|"Maintenance allowlist only"| outside
```

The full diagram, the IP plan, and the build steps are in [docs/architecture/overview.md](docs/architecture/overview.md). Read [the rules of engagement](docs/architecture/rules-of-engagement.md) before building anything.

## What this lab demonstrates

| Competency | Where it shows up | Related study |
| --- | --- | --- |
| Network segmentation and name resolution | IP plan, isolation checks, proxy window | Network+ |
| Windows and directory administration | Forest build, audit policy, LAPS and gMSA notes | Security+, AZ-104 |
| Linux administration and host logging | nginx vhost, auditd rules, triage commands | Linux+ |
| Endpoint and host hardening | `Get-LabHardeningReport.ps1`, hardening scenario | Security+, A+ |
| Log pipelines | Wazuh or Elastic on the lab network, optional Sentinel path | CySA+, Cloud+, AZ-104 |
| Detection engineering | Sigma, KQL, and Wazuh rules with tuning notes | CySA+ |
| Email authentication and phishing triage | Header guide, `seclab-phish`, playbook | Security+, CySA+ |
| Attack-surface thinking for a name I own | OSINT method, ethics page, report template | Security+ |
| Incident handling | NIST SP 800-61 playbooks, custody and timeline templates | CySA+, Security+ |
| Automation and repeatable checks | Python package, Pester tests, GitHub Actions | Python, PowerShell |

## Repository map

| Path | Contents |
| --- | --- |
| `docs/architecture/` | Network, build, update path, rules of engagement |
| `docs/detection/` | Log onboarding, the detection catalog, how I test a rule |
| `docs/phishing/` | Header analysis, the parser, the triage playbook |
| `docs/osint/` | Ethics, method, defender use, report template |
| `docs/scenarios/` | Recon, web, authentication failures, outdated service, hardening |
| `docs/incident-response/` | NIST playbooks, triage commands, templates |
| `docs/automation/` | How to run the tools |
| `rules/sigma/`, `rules/kql/`, `rules/wazuh/` | Detection content |
| `configs/` | Sysmon, auditd, nginx, Wazuh agent snippet, audit policy |
| `src/seclab/` | Parser, triage, IOC classification |
| `tools/hardening/` | Read-only Windows report and Pester tests |
| `samples/` | Synthetic mail and synthetic fixtures for the unit tests |
| `evidence/` | Where my own captures go. Empty in git. |

A page index is in [docs/README.md](docs/README.md).

## Quick start

The tools run without the hypervisor. The lab build is optional and longer.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check .
pytest
seclab-phish samples/email/benign.eml
seclab-triage samples/fixtures/events.jsonl
seclab-ioc samples/fixtures/indicators.txt --context samples/fixtures/context.json
```

On a Windows lab VM:

```powershell
.\tools\hardening\Get-LabHardeningReport.ps1 -OutputPath C:\Lab\hardening.json
```

Continuous integration is `.github/workflows/ci.yml`: ruff and pytest on Ubuntu, PSScriptAnalyzer and Pester on Windows.

To build the VMs, start at [docs/architecture/build-guide.md](docs/architecture/build-guide.md). Do not attach a lab VM to the home LAN. Do not commit passwords, agent keys, or API keys. Optional lookups read `VT_API_KEY` and `URLSCAN_API_KEY` from the environment and stay off unless you ask for them.

## License

MIT. See [LICENSE](LICENSE).

## Authorship

Documentation and tooling scaffolding were drafted with AI-assisted tooling and are validated in my lab.
