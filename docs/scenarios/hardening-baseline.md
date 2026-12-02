# Hardening baseline

This is the defend half, collected in one place, after the exercises have shown me what the lab looks like when a control is missing. I apply it to `LAB-DC01`, `LAB-WS01`, and `LAB-WEB01`. I do not apply it to `LAB-VULN01` and then expect the vulnerable lessons to keep working.

The PowerShell report is `tools/hardening/Get-LabHardeningReport.ps1`. It is read-only. A Pass is the lab baseline in that script. I still compare the host to the CIS benchmark PDF for the OS build I installed. The script is not a CIS certification, and it does not change settings for me. I change settings on purpose, in a window, with a snapshot.

## Windows

| Control | Why it is on this list | Where I confirm it |
| --- | --- | --- |
| Firewall on for all profiles | A scan from Kali should meet a policy, not an open stack | Hardening report, firewall check |
| No default gateway outside maintenance | Isolation | Hardening report, route check |
| SMBv1 off | The lab has no client that needs it | Hardening report |
| SMB signing required | Relay-style abuse gets harder when signing is required | Hardening report |
| Guest disabled | There is no guest role in this forest | Hardening report |
| `LmCompatibilityLevel` 5 | Refuse LM and NTLMv1 | Hardening report, then a lab logon test |
| WDigest `UseLogonCredential` 0 | Do not store cleartext credentials for WDigest | Hardening report |
| AutoRun 255 | A lab VM has no reason to auto-run removable media | Hardening report |
| Script block logging | The 4104 rules are blind without it | Hardening report and a 4104 test |
| LLMNR off | Name resolution stays on DNS I run | Hardening report |
| Defender real-time on | I do not exclude the whole disk | Hardening report |
| Local administrators reviewed | `alice` is not an admin. Domain Admins on the workstation is the default I remove once I have another admin path | Hardening report |
| Audit policy | The detection catalog assumes these subcategories | `auditpol` and the report |
| Password length and lockout | Spray and brute-force rules assume a policy exists | Domain GPO, not only local `net accounts` |
| LAPS | The workstation local admin password is not a shared static secret | Microsoft's current LAPS documentation |
| Protected Users for `lab-admin` | No NTLM, no RC4, no delegation for that account | After I have a break-glass path |
| gMSA instead of `svc-files` | The RC4 ticket lesson ends with the service account being the wrong design | Microsoft's gMSA documentation |
| RDP off, or NLA and the lab subnet only | The lab does not need remote desktop from the house | Hardening report |

I also turn off any protocol the forest does not need. If I am not sure whether something is required, I snapshot, disable it, and try a logon and a Group Policy refresh. I write down what broke.

## Linux

- Unattended-upgrades or a manual patch window, never a permanent gateway.
- SSH keys, no passwords, allowlist of users, listening on the lab address.
- auditd rules loaded, and a note if I dropped the root `execve` watch because of volume.
- nginx as in `configs/nginx/lab-web.conf`.
- The web account is not a sudoer.
- UFW or nftables default deny, with the ports from the IP plan.
- No Docker on `LAB-WEB01`. Docker for DVWA stays on `LAB-VULN01`.

## Identity

- Separate admin and user. I log on to the workstation as `alice`.
- Domain Admins is not a daily group.
- Service accounts do not have interactive logon.
- I rotate the KRBTGT password twice, on a schedule, using Microsoft's guidance, after the forest is stable. I do not do it in the middle of a detection test. Twice matters because of the password history. I follow the vendor procedure rather than inventing a reset script in this repo.
- I snapshot before I touch KRBTGT.

## Evidence

### Evidence slot: `scenario-harden-01`

Capture: the JSON from `Get-LabHardeningReport.ps1` on `LAB-WS01` and `LAB-DC01`, and a note of every Review or Fail you have not yet changed.

Save as: `evidence/scenario-harden-01.json`

> Slot empty. Add your own capture. Do not invent command output.

A Fail I have not fixed is a better portfolio artifact than a report I edited until it was green.
