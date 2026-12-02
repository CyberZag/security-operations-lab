# Log onboarding

A detection rule is a guess until the event it names is actually in the SIEM. I onboard logs before I tune thresholds. I also write down which shipper I used, because two shippers on one host make every count look twice as large.

## Choice of pipeline

I run one of these, not all of them:

| Pipeline | When I choose it | Where it lives |
| --- | --- | --- |
| Wazuh agent to `LAB-SIEM01` | Default. Stays on `10.10.10.0/24`. | Manager `10.10.10.60`, agents on the Windows and Linux VMs. |
| Elastic, Winlogbeat, Filebeat | When I want the Beats path instead of Wazuh. I do not add it on top of Wazuh. | Same SIEM host, different software. |
| Microsoft Sentinel | Optional, later, in a tenant I control. Needs a maintenance-window egress path and a budget. | One forwarder, not every VM. |

The rules in `rules/wazuh/` assume the Wazuh 4.x Windows eventchannel field names (`win.system.eventID`, `win.eventdata.*`). The Sigma rules use the logical Windows fields (`EventID`, `TargetUserName`, `IpAddress`). The KQL files name a table. If my collector uses a different table, I change the table and I say so in the evidence slot. I do not pretend the query returned rows I have not seen.

### Evidence slot: `log-path-01`

Capture: for each VM, the shipper I installed and the manager address. No agent keys.

Save as: `evidence/log-path-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## Windows audit policy

The subcategory list and the `auditpol` commands are in [configs/windows/audit-policy.md](../../configs/windows/audit-policy.md). I apply them with a GPO so `LAB-WS01` and `LAB-DC01` match. Command-line process creation is a separate policy. Without it, event 4688 exists and the command line does not, and a hunt for an encoded PowerShell process gets much weaker. Script block logging (4104) is the better source for PowerShell, and it has its own policy.

I confirm the policy twice: `gpresult` to see that the GPO applied, and `auditpol /get /category:*` to see the effective setting. The hardening script parses the English `auditpol` text. A localized Windows install needs a different parser. I record that limitation instead of forcing a Pass.

Field reference for the failures I care about, from Microsoft's documentation, not from a capture:

| Event | What it is | Fields I keep |
| --- | --- | --- |
| 4625 | Failed logon | TargetUserName, IpAddress, WorkstationName, Status, SubStatus, LogonType |
| 4771 | Kerberos pre-authentication failed | TargetUserName, IpAddress, Status |
| 4624 | Successful logon | TargetUserName, IpAddress, LogonType, WorkstationName |
| 4720 | User created | SubjectUserName, TargetUserName |
| 4732 | Member added to a local security group | SubjectUserName, MemberName, TargetSid |
| 4728 | Member added to a global security group | SubjectUserName, MemberName, TargetSid |
| 4698 | Scheduled task created | SubjectUserName, TaskName, TaskContent |
| 4769 | Kerberos service ticket requested | ServiceName, TicketEncryptionType, Status, IpAddress, TargetUserName |
| 1102 | Audit log cleared | SubjectUserName |
| 4104 | PowerShell script block | ScriptBlockText |
| 7045 | Service installed, System log | ServiceName, ImagePath, AccountName |

Status and substatus on 4625 are documented by Microsoft. `0xC000006D` is a failed logon. Substatus `0xC000006A` is a bad password. Substatus `0xC0000064` means the account name does not exist. I use those fields to tell a mistyped password from a list of names that are partly wrong. I do not need a tool output to know the field exists. I do need my own log to know it fired.

4771 status `0x18` is `KDC_ERR_PREAUTH_FAILED`.

4769 encryption type `0x17` is RC4-HMAC. `0x12` is AES256. A successful ticket has status `0x0`.

## Sysmon

I install Sysmon from Microsoft and I check the signature. The lab config is [configs/sysmon/lab-sysmon.xml](../../configs/sysmon/lab-sysmon.xml). It keeps process creation, network connections except loopback and the Wazuh ports, Run and RunOnce registry sets, startup-folder file creates, and DNS queries.

Excluding destination ports 1514 and 1515 keeps the agent from filling the disk. It also hides anything else that uses those ports. I wrote that tradeoff into the config comment so I do not forget it while reading a timeline.

Sysmon event 1 is process create. Event 3 is network connect. Event 13 is a registry value set. The Run key Sigma rule uses category `registry_set`, which lines up with event 13.

### Evidence slot: `sysmon-config-01`

Capture: `sysmon64.exe -c` showing the config file path, and one real event 1 from the lab VM.

Save as: `evidence/sysmon-config-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## Linux: auditd and nginx

[configs/auditd/lab.rules](../../configs/auditd/lab.rules) watches identity files, sudoers, sshd, the web root, nginx and Apache config directories, cron, and systemd unit files. It also audits `execve` by root. That last rule is noisy. If `LAB-SIEM01` fills its disk, I remove the root execve watch and I write down that I removed it. I do not pretend the watch is still there.

I do not add a watch on `/var/log` itself. Every log write would become an audit event.

Nginx access and error logs stay on disk even when the agent is down. The vhost in [configs/nginx/lab-web.conf](../../configs/nginx/lab-web.conf) sets the paths. I confirm log rotation does not delete the only copy before the agent has read it.

Forwarding options, one of them:

- Wazuh agent, localfile entries for `/var/log/nginx/lab.access.log` and `/var/log/audit/audit.log`.
- rsyslog to `10.10.10.60:514` with a firewall rule that allows that flow only from the lab subnet. I use this only if I am not already using the agent for the same file.

### Evidence slot: `auditd-loaded-01`

Capture: `auditctl -l` after `augenrules --load`.

Save as: `evidence/auditd-loaded-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## Wazuh checks before I trust a rule

1. The agent on the VM is connected to `10.10.10.60`, not to a hostname that might resolve somewhere else.
2. `wazuh-logtest` accepts a sample of a real event I copied from the agent queue or from the archives, and it shows the rule id I expected.
3. Rule IDs in this repo sit between `100110` and `100199`. If the manager already uses that range, I renumber and I record the map.
4. Parent groups (`windows`, `web`, `accesslog`, `sysmon`) come from the stock ruleset. If logtest shows a different group, I edit `if_group`. A rule that never matches its parent never fires, and silence is not a clean network.

## Elastic alternative

Winlogbeat on Windows collects Security, System, Sysmon, and `Microsoft-Windows-PowerShell/Operational`. Filebeat on Linux collects nginx and the audit log. I set the output to `https://10.10.10.60:9200` or the Beats port I actually opened, bound to the lab address. I do not open 9200 on a public interface. There is no public interface. I still bind it to `10.10.10.60`.

Index templates and the version of the stack go in the evidence slot, not in this file, because I do not want a version number here that I have not installed.

## Sentinel alternative

This path is optional and off by default.

- Resource group and Log Analytics workspace in a tenant I control. RBAC so only my account can read the workspace.
- One forwarder. The Windows and Linux VMs do not each get a public path.
- I start with Security and Sysmon, filtered. Full process creation from a noisy lab will dominate the bill. I estimate ingestion before I enable it, using the workspace's own usage report after a short test, and I record that number only after I have seen it.
- The KQL in `rules/kql/` is the analytics-rule text. I paste it into a scheduled query only after a hunt query returns the shape I expect.
- Workspace keys, the workspace ID, and the tenant ID stay out of git.

AZ-104 covers the administration of that workspace. CySA+ covers what I ask the workspace to show me. Neither one is a substitute for the event being present.

## Time and identity

I confirm the DC, the workstation, the web server, and the SIEM agree within a few seconds. I store the timeline in UTC. I display Toronto time only on the console.

I add the lab DNS records before I onboard, so a log line that contains `LAB-WS01` and a line that contains `10.10.10.30` join without a manual lookup.
