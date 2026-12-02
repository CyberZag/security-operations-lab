# Evidence slots

This directory is for captures I produce from my own lab. Images and text exports are gitignored until I explicitly add a file I have reviewed. The slots below are empty on purpose. I do not fill them with output I did not collect.

| Slot | What to capture |
| --- | --- |
| `roe-isolation-01` | No default route, and a failed attempt to leave `10.10.10.0/24` |
| `build-network-01` | Hypervisor lab network, `10.10.10.1/24`, no uplink |
| `net-plan-01` | Addresses and routes from the running VMs |
| `net-dns-01` | Lab name resolves, a public name does not |
| `vm-inventory-01` | Hypervisor inventory |
| `update-proxy-01` | Proxy allowlist and bind address |
| `build-dc-01` | Domain `lab.example` and the lab accounts |
| `build-ws-join-01` | Workstation domain join |
| `sysmon-signature-01` | Authenticode status for Sysmon |
| `sysmon-config-01` | Loaded Sysmon config |
| `audit-policy-01` | Effective audit policy |
| `build-web-01` | nginx test and listening addresses |
| `build-vuln-01` | Which vulnerable target I chose, and the ports I saw |
| `build-siem-01` | SIEM version and agent list, no keys |
| `build-sentinel-01` | Only if I built the optional workspace |
| `log-path-01` | Which shipper each VM uses |
| `auditd-loaded-01` | `auditctl -l` |
| `detection-test-4625-01` | A real 4625 or 4771 and the rule result |
| `detection-test-4732-01` | A real 4732 and the rule result |
| `detection-test-4104-01` | A real 4104 and the rule result |
| `detection-test-4769-01` | A real 4769, or a note that no RC4 ticket appeared |
| `detection-test-4698-01` | A lab scheduled task and the 4698 |
| `detection-test-7045-01` | A 7045 |
| `detection-test-runkey-01` | A Sysmon 13 on a Run key |
| `detection-test-web-01` | One web log line and the rule result |
| `scenario-nmap-01` | Ping scan of the lab subnet |
| `scenario-web-01` | DVWA exercise log and detection |
| `scenario-spray-01` | Correlation result for lab authentication failures |
| `scenario-service-01` | One vulnerable service, and whether a rule matched |
| `scenario-harden-01` | Hardening report JSON |
| `phish-report-01` | A parser report I am willing to publish |
| `osint-whois-01` | WHOIS or RDAP for a domain I may query |
| `osint-crtsh-01` | Certificate transparency for a domain I may query |
| `osint-dns-01` | Subdomain tool output for a domain I may query |
| `osint-asm-01` | Inventory diff |
| `ir-timeline-01` | A timeline from an exercise |
| `ir-custody-01` | A custody form from an exercise |

Name files `evidence/<slot>.txt`, `.json`, or `.png`.
