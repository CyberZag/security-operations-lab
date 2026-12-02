# Documentation map

Start with the [rules of engagement](architecture/rules-of-engagement.md). Then the build, then one detection, then one playbook.

| Section | Pages |
| --- | --- |
| Architecture | [Overview](architecture/overview.md), [IP plan](architecture/network-and-ip-plan.md), [VM specs](architecture/vm-specs.md), [Build](architecture/build-guide.md), [Updates](architecture/update-path.md), [Rules](architecture/rules-of-engagement.md) |
| Detection | [Onboarding](detection/log-onboarding.md), [Catalog](detection/detection-catalog.md), [Testing](detection/testing-detections.md) |
| Phishing | [Headers](phishing/header-analysis.md), [Tool](phishing/tool.md), [Triage](phishing/triage-playbook.md) |
| OSINT | [Ethics](osint/legal-and-ethics.md), [Method](osint/methodology.md), [Defender use](osint/defensive-use.md), [Template](osint/report-template.md) |
| Scenarios | [Recon](scenarios/network-recon.md), [Web](scenarios/web-application.md), [Authentication](scenarios/password-spraying.md), [Vulnerable service](scenarios/vulnerable-service.md), [Hardening](scenarios/hardening-baseline.md) |
| Incident response | [Phases](incident-response/nist-phases.md), [Phishing](incident-response/phishing.md), [Account](incident-response/compromised-account.md), [Endpoint](incident-response/endpoint-malware.md), [Web](incident-response/web-server.md), [Windows triage](incident-response/triage-windows.md), [Linux triage](incident-response/triage-linux.md) |
| Templates | [Custody](incident-response/templates/chain-of-custody.md), [Timeline](incident-response/templates/timeline.md), [Report](incident-response/templates/post-incident-report.md), [Evidence log](incident-response/templates/evidence-log.md) |
| Automation | [Tools](automation/tools.md) |

Rules live in `rules/`. Config fragments live in `configs/`. Empty capture slots are listed in `evidence/README.md`.
