# Detection catalog

Each rule in `rules/` is a lab starting point. The threshold numbers are choices I wrote down so the lab has something to tune. They are not a measured false-positive rate, and they are not a count of attacks. Sigma correlation syntax does not run on every backend. Where the count matters, the KQL file and the Wazuh frequency rule are the implementations I can actually execute. I still keep the Sigma form so the logic is portable.

Field names in the "what I expect" notes come from Microsoft's event documentation. They are a dictionary. They are not a screenshot of my SIEM.

## Failed logon, brute force, and password spray

**Rationale.** A single bad password is normal. Many failures against one account from one host is a brute-force pattern (T1110.001). Many accounts from one host in a short window is a spray pattern (T1110.003). Sprays stay under a per-account lockout by moving to the next name. If I only alert on one account, I miss the spray. Event 4771 is the Kerberos view of the same problem. Status `0x18` is pre-authentication failed.

**ATT&CK.** T1110, T1110.001, T1110.003. Credential Access.

**Log source.** Windows Security on `LAB-DC01` and `LAB-WS01`. The domain controller sees Kerberos. The workstation sees local logons and some network logons. I collect both.

**Rules.**

- `rules/sigma/win_failed_logon.yml` is low, a hunt, and it drops machine accounts (`TargetUserName` ending in `$`).
- `rules/sigma/win_bruteforce_failed_logon.yml` is more than 10 failures for the same account and source in 5 minutes.
- `rules/sigma/win_password_spray.yml` is more than 8 distinct accounts from one source in 10 minutes.
- `rules/sigma/win_kerberos_preauth_failed.yml` is the 4771 form of the brute-force threshold.
- Wazuh `100110`, `100111`, `100112`, `100120`, `100121`.
- `rules/kql/win_bruteforce_failed_logon.kql`, `win_password_spray.kql`, `win_kerberos_preauth_failed.kql`.

**False positives.** A user typing the wrong password. A script I am testing. A laptop with a saved password after I change the lab account. Clock skew can create Kerberos failures that are not guesses. Machine accounts are filtered because they are noisy and they are a different investigation.

**Tuning.** I do not page on a single 4625. I start with the thresholds above, I run the lab for a week of normal use (my own logons, reboots, agent installs), and I move the threshold if my own activity crosses it. I exclude `IpAddress` of `-`, `127.0.0.1`, and `::1` if the collector fills those in for local failures. I do not exclude `10.10.10.10` permanently. That is Kali. If Kali is supposed to be quiet, a 4625 from Kali is the point. During an exercise I expect the rule to fire, and I label the exercise in the timeline so I do not later call it an unknown incident.

Substatus helps the investigation and is a poor paging key by itself. A spray that uses a mix of real and fake names produces both `0xC000006A` and `0xC0000064`. I keep both in the hunt.

**Test.** After the audit policy is on, I generate failures only against `lab.example` from `LAB-KALI` or with the Atomic Red Team test for T1110.003, aimed at `LAB-DC01`. The procedure is the Atomic Red Team page for that technique, not a command I copied into this repo. I confirm 4625 or 4771 in the Security log, then in the SIEM, then that the correlation rule matches in `wazuh-logtest` or in a KQL hunt. I record the rule id and the timestamp. I do not record a count I did not export.

### Evidence slot: `detection-test-4625-01`

Capture: one real 4625 or 4771 from the lab, with the rule id that matched, or a note that the rule did not match and why.

Save as: `evidence/detection-test-4625-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## New local admin, privileged domain group, new user

**Rationale.** Persistence and privilege movement often look like a new member of Administrators or Domain Admins (T1098), sometimes preceded by a new account (T1136.001). The local Administrators SID is always `S-1-5-32-544`. Domain Admins ends in `-512`, Schema Admins in `-518`, Enterprise Admins in `-519`. The domain prefix changes. The suffix does not.

**ATT&CK.** T1098, T1136.001.

**Log source.** Windows Security. 4732 is the local group. 4728 is the global group. 4720 is the create.

**Rules.** `win_local_administrators_member_added.yml`, `win_privileged_domain_group_member_added.yml`, `win_user_account_created.yml`. Wazuh `100130`, `100131`, `100132`. KQL `win_local_administrators_member_added.kql`.

**False positives.** The lab build itself. Installing an agent that adds a service account to Administrators. Windows LAPS deployment. My own `lab-admin` grant.

**Tuning.** After `baseline-logged`, I treat a new 4732 or 4728 as something I must recognize. I do not exclude Domain Admins adds. They are rare and they are the change I most want to see. I can exclude a specific member SID that LAPS documents, after I have seen that SID in my own lab, and I write the exclusion into the rule with a comment that names the change window. I do not exclude "all of OU=LabAdmins" without looking.

**Test.** On `LAB-WS01` I add a lab account to the local Administrators group and I remove it again, or I use the Atomic Red Team test for T1098. I expect 4732 with target SID `S-1-5-32-544`. I then run `tools/hardening/Get-LabHardeningReport.ps1` and I expect the local administrator check to notice a day-to-day account if I added `alice`. I remove the membership before I snapshot `baseline-logged`.

### Evidence slot: `detection-test-4732-01`

Capture: the 4732 you produced and the matching SIEM alert id, or the logtest transcript.

Save as: `evidence/detection-test-4732-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## Suspicious PowerShell

**Rationale.** Script block logging records the code PowerShell actually ran, after it has decoded some layers (T1059.001). Event 4104 with `-enc`, `-encodedcommand`, `FromBase64String`, `Invoke-Expression`, or `DownloadString` is a hunt. The tighter rule wants an encoded-command marker and a download or `Invoke-Expression` in the same block. Neither rule is a verdict. I read the script block.

**ATT&CK.** T1059.001.

**Log source.** `Microsoft-Windows-PowerShell/Operational`, event 4104. The log does not exist in a useful form until script block logging is enabled. The hardening check fails that control on purpose when the policy is missing.

**Rules.** `win_powershell_encoded_command.yml` (medium), `win_powershell_encoded_download.yml` (high). Wazuh `100140` and `100141`. KQL `win_powershell_encoded_command.kql`, pointed at the Event table. If 4104 landed somewhere else, I change the table.

**False positives.** Installers and automation that encode a command on purpose. An Atomic Red Team test I just ran. A long script block that contains the word because it is this repository's detection text, if I ever dot-source a script that includes those strings. The hardening script does not.

**Tuning.** I keep the broad rule as a hunt and the tight rule as the one I would page on in a larger environment. In this lab I can page on the broad rule, because the only PowerShell is mine. I exclude a path such as `C:\Lab\tools\` only after I have seen my own scripts there and I am willing to miss something that copies itself into that folder. Exclusion of a path is a blind spot. I write the blind spot down.

**Test.** Atomic Red Team T1059.001 includes tests that produce script block events. I run one test from the upstream instructions, on `LAB-WS01`, inside the lab. I confirm 4104 contains the marker, and that rule `100140` matches in logtest. I do not paste the test command into this repo.

### Evidence slot: `detection-test-4104-01`

Capture: the 4104 you produced, trimmed to the marker and the timestamp. Do not include a live payload you would not want in git. A description of the marker plus the event record id is enough.

Save as: `evidence/detection-test-4104-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## Kerberoasting pattern (RC4 service ticket)

**Rationale.** Event 4769 with encryption type `0x17` and status `0x0` is a successful service ticket encrypted with RC4 (T1558.003). Offline guessing is easier against RC4 than against AES. `krbtgt` requests and computer accounts (service name ending in `$`) are normal enough that I filter them in the starter rule. What remains is a user service account. I created `svc-files` in the build guide for this reason. The defensive end state is a group managed service account and AES, not "leave RC4 because the rule works."

**ATT&CK.** T1558.003.

**Log source.** Security log on the domain controller. This event is not on the workstation.

**Rules.** `win_kerberoast_rc4.yml`. Wazuh `100150`, with `100151` as a level-0 suppression for `krbtgt` and names ending in `$`. I confirm that suppression in `wazuh-logtest`. If my Wazuh version does not treat level 0 as a suppression, I delete `100151` and I filter in the view. KQL `win_kerberoast_rc4.kql`.

**False positives.** A legacy service that still requests RC4. My own exercise.

**Tuning.** I list the service names that legitimately use RC4 in this lab, after I have seen them, and I exclude those exact names. I do not exclude `0x17` globally. I also watch for one account requesting many different service names in a short window. The starter rule is one event. The follow-up hunt is a count by `TargetUserName`.

**Test.** Atomic Red Team T1558.003, from the upstream instructions, against `LAB-DC01` only, using the lab service account. I expect 4769 with `0x17`. If the domain is already AES-only, the test may not produce `0x17`, and that is a successful hardening outcome. I record "no 0x17 observed" rather than weakening the domain so the alert will fire.

### Evidence slot: `detection-test-4769-01`

Capture: a 4769 from the lab, or an explicit note that the domain produced no RC4 ticket during the test.

Save as: `evidence/detection-test-4769-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## Scheduled task persistence

**Rationale.** Event 4698 is the creation of a scheduled task (T1053.005). The event can include the task XML, which is the part I want in the case notes: the action, the principal, and the trigger.

**ATT&CK.** T1053.005.

**Rules.** `win_scheduled_task_created.yml`. Wazuh `100160`. KQL `win_scheduled_task_created.kql`.

**False positives.** Windows itself, installers, the Wazuh agent, and Sysmon's own setup.

**Tuning.** I do not exclude `\Microsoft\Windows\` in the starter rule. That path is also where someone hides a task. After I have a baseline snapshot, I export the task names present on `baseline-logged` and I use that list as an allowlist for a second, quieter rule. The broad rule stays. The quiet rule is what I would page on. Building that allowlist is an evidence slot, not a list I can invent today.

**Test.** Create a task with `schtasks` or the Scheduled Task UI on `LAB-WS01`, action `notepad.exe` or another benign binary, name `LabDetectionTest`. Confirm 4698. Delete the task. Atomic Red Team T1053.005 is the upstream test if I want their procedure instead.

### Evidence slot: `detection-test-4698-01`

Capture: the 4698 for `LabDetectionTest`, then confirmation the task is gone.

Save as: `evidence/detection-test-4698-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## New service

**Rationale.** System event 7045 is a new service (T1543.003). The image path is the field that separates "Wazuh agent install" from "a binary in a user-writable directory."

**ATT&CK.** T1543.003.

**Rules.** `win_service_installed.yml`. Wazuh `100161`. KQL `win_service_installed.kql` reads the `Event` table. 7045 is not a Security log event. If the query is empty, the collector did not ship the System log, and that is the finding.

**False positives.** Sysmon, the Wazuh agent, Windows Update, print drivers.

**Tuning.** Same baseline approach as tasks. A tighter hunt is `ImagePath` outside `C:\Windows\` and `C:\Program Files\`. I apply that tighter hunt after I have seen one legitimate installer land in `C:\Program Files\`, so I know the path filter matches my collector's escaping.

**Test.** Install a benign service or use Atomic Red Team T1543.003 from the upstream page. Confirm 7045, then remove the service if the test created one.

### Evidence slot: `detection-test-7045-01`

Capture: the 7045, including ServiceName and ImagePath.

Save as: `evidence/detection-test-7045-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## Run and RunOnce keys

**Rationale.** A value under `CurrentVersion\Run` or `RunOnce` runs at logon (T1547.001). Sysmon event 13 sees the set. The Security log does not, unless I add an object-access audit on that key. I use Sysmon.

**ATT&CK.** T1547.001.

**Rules.** `win_run_key_set.yml`. Wazuh `100170`, group `sysmon`. KQL `win_run_key_set.kql`.

**False positives.** Installers adding a startup entry. My own lab tool if I put one there.

**Tuning.** A tighter rule requires the details (the command) to point outside `C:\Program Files\` and `C:\Windows\`. I keep the broad rule until that tighter one has been tested against a real event, because a parser that stores the path in `Details` versus `TargetObject` will silently miss it.

**Test.** Add a Run value whose data is `C:\Windows\System32\notepad.exe`, confirm Sysmon 13 and the SIEM rule, then delete the value.

### Evidence slot: `detection-test-runkey-01`

Capture: the Sysmon 13, TargetObject, and confirmation the value was removed.

Save as: `evidence/detection-test-runkey-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## Web attacks in the server log

**Rationale.** `LAB-WEB01` and `LAB-VULN01` write access logs. Traversal tokens, SQL-shaped tokens, and scanner names are coarse filters (T1190, and T1595 for the scan). Keyword rules fire before I have a perfect parser, and they also fire when the token is in a referrer or a user agent. That is acceptable in a two-server lab and sloppy on a busy site. The fix is to move the check onto the URL path once the parser extracts it.

**ATT&CK.** T1190, T1595.

**Rules.** `web_path_traversal.yml`, `web_sql_pattern.yml`, `web_scanner_useragent.yml`. Wazuh `100180`, `100181`, `100182`. KQL `web_attack_tokens.kql` uses a placeholder table name `LabWebLogs`. I replace that name with the table or index I actually created.

**False positives.** A search box that contains the word "select". A lab note that mentions a tool by name. The DVWA exercise, which I expect to fire these rules. I label that exercise in the timeline.

**Tuning.** Scope the rules to the vhost log, not to every file on the SIEM. Exclude static extensions if the token shows up in unrelated fields. Do not tune the rule into silence on `LAB-VULN01` and then claim the vulnerable app is monitored.

**Test.** The web scenario sends traffic at `LAB-VULN01` only, following the DVWA documentation. I then read `/var/log/nginx` or the Apache access log and the SIEM. The detection content in this repo is the defender side. I do not store exploit strings in the scenario write-up.

### Evidence slot: `detection-test-web-01`

Capture: one access-log line you actually produced, and the SIEM rule id. Trim or redact nothing that is already synthetic. Do not paste a long exploit string into git if a short description of the matching rule is enough.

Save as: `evidence/detection-test-web-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## Audit log cleared

**Rationale.** Event 1102 means the Security log was cleared (T1070.001). In a lab I might do that by mistake during a reset. If I did not, the useful record is whatever the SIEM already stored, plus Sysmon and the PowerShell log, which are separate files.

**Rules.** `win_audit_log_cleared.yml`. Wazuh `100190`.

**Tuning.** None. I want this to be loud. The false positive is me.

**Test.** I do not clear the Security log on the domain controller as a casual test. If I test 1102, I do it on a disposable snapshot of `LAB-WS01`, after the SIEM has a copy, and then I revert the snapshot.

## Phishing signals

The parser and the playbook are under `docs/phishing/`. Two Sigma rules match the parser's own JSON if I ship that JSON into the SIEM: `email_auth_failure.yml` and `email_high_band.yml`. Two KQL files target the optional Microsoft 365 `EmailEvents` table: `email_dmarc_or_spf_fail.kql` and `email_display_name_watched_domain.kql`. Those KQL files do nothing until that table exists. I do not describe them as findings from a tenant I have not connected.

**False positives.** Mailing lists break DMARC alignment. The synthetic lure in `samples/email/` scores high on purpose. A newsletter with the word "urgent" plus a missing DMARC record can reach the medium band. The weight of the urgency phrase is 5. I do not page on it alone.

**Tuning.** Watched domains in the KQL file start as `lab.example`. I add a domain only when I own it. I confirm the `AuthenticationDetails` column against the current `EmailEvents` schema before I enable a scheduled rule. Schemas move.
