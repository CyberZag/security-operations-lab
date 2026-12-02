# Testing detections

I test a detection by producing the event on a lab VM and confirming three layers: the Windows or Linux log, the shipper, and the rule. A rule that matches in a unit test of the YAML is not the same thing. `tests/test_rules.py` only checks that the files are well formed.

## Order

1. Snapshot `pre-detection-YYYYMMDD`.
2. Confirm the audit policy or Sysmon config for that event is actually on. The hardening report is the Windows check.
3. Produce the activity from `LAB-KALI` or on the target, inside `10.10.10.0/24`, using the upstream tool's documentation.
4. Find the raw event. Event Viewer, `Get-WinEvent`, `ausearch`, or the web access log.
5. Find the same timestamp in the SIEM.
6. Run `wazuh-logtest` or the KQL hunt. Record the rule id.
7. If it did not fire, write down which layer was empty. Do not lower the rule until I know the event existed.
8. Revert the snapshot if the test created a user, a service, a task, or a Run key.

## Atomic Red Team

Atomic Red Team is the test catalog I use for Windows techniques. The technique pages are the procedure:

- T1110.003 for spray-style failures
- T1098 for account manipulation
- T1059.001 for PowerShell
- T1558.003 for Kerberos service tickets
- T1053.005 for scheduled tasks
- T1543.003 for a new service
- T1547.001 for a Run key

I follow those pages on `LAB-WS01` or `LAB-DC01`. I do not copy the atomic commands into this repository. Some tests change the host. The snapshot is how I undo that. I read the test's cleanup section and I run it, and I still revert if I am unsure.

I do not run Atomic tests against a host outside the lab, and I do not point them at `lab.example` from a machine that also has a route to the internet.

## What I write down

For each test, the evidence file gets:

- UTC timestamp
- Host name
- Event id
- Rule id in this repo
- Whether the SIEM showed it
- What I had to fix in the pipeline if it did not

I do not write an alert total for the week unless I exported the count from the SIEM and I am willing to show the query. A remembered number is not a result.

## Lab web and lab Linux

DVWA's own lessons are the web test, against `http://10.10.10.50` only. Metasploitable's published guide is the vulnerable-service test. auditd is tested by a benign change I can explain, such as adding a file under `/var/www/html` and confirming the `lab_webroot` key in `ausearch`. I do not need an exploit to prove the watch is loaded.

## After the test

I update the tuning note in this catalog only when I have a concrete false positive from the lab: the event, the reason it was benign, and the exclusion I added. An exclusion without that note does not belong in the rule.
