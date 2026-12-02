# Scenario: authentication failures against the lab directory

## Purpose

I want failed logons from one lab source, across more than one lab account, so I can see 4625 and 4771 and confirm the spray-pattern rule. I also want the lockout policy to be something I have met on purpose, so I know how I get back in.

## Scope

Source: `LAB-KALI` or `LAB-WS01`. Target: `LAB-DC01` only, accounts that exist only in `lab.example` (`alice`, `bob`, `carol`, and the service account if I created it). Snapshot `pre-spray-YYYYMMDD`. I have a console session on the domain controller before I start, so a lockout does not strand me.

I do not point an authentication attempt at any address outside `10.10.10.0/24`. I do not use a password I use for a real account. I do not put the password in git.

## Exercise

The procedure I follow is the Atomic Red Team page for T1110.003, or a single lab client that authenticates to the domain controller and nowhere else. I read that page and I run it inside the snapshot. I do not copy the atomic command into this repository.

I stop when I have enough failures to cross the lab threshold (more than 8 distinct accounts is the starter spray rule; more than 10 failures of one account is the brute-force rule). I do not keep going to "see the lockout landscape." If I want to observe lockout, I do it to one lab account and I unlock it from the console session I already opened.

## What I expect in the logs

Dictionary, not a capture:

- 4625 on the domain controller, `IpAddress` `10.10.10.10` or the workstation, `TargetUserName` set to the lab account, status `0xC000006D`, substatus `0xC000006A` for a bad password.
- 4771 with status `0x18` if the attempt was Kerberos.
- 4740 if I actually locked an account. That event is the availability impact of the exercise. I treat it as such.
- A following 4624 for the same account is a different question: something succeeded. I investigate that before I call the exercise finished. In a planned exercise the success should be me, from a known host, and the logon type should match how I logged in.

## Detection

Rules: `win_password_spray.yml`, `win_bruteforce_failed_logon.yml`, `win_kerberos_preauth_failed.yml`, Wazuh `100111` and `100112`. I want the correlation, not the single 4625. If the single event is in the SIEM and the correlation is not, the frequency settings or the field name (`win.eventdata.ipAddress`, `win.eventdata.targetUserName`) do not match the decoder. I fix the rule with logtest. I do not claim the control worked.

## Hardening

- Account lockout is on in the domain policy. The lab target in the hardening script is a threshold between 1 and 10, and a minimum password length of 14. I confirm I am looking at the domain GPO, not a stale local policy on the workstation.
- `alice`, `bob`, and `carol` are not administrators. A guessed password for `alice` should not be a path to the domain.
- I disable NTLM where the lab still functions, and I record what broke. `LmCompatibilityLevel` 5 is the script's Pass condition. If a lab client cannot speak NTLMv2, I fix the client. I do not leave LM enabled.
- Windows LAPS holds the workstation's local administrator password so it is not a shared secret I typed into the exercise.
- Privileged accounts go in Protected Users when I have read the Microsoft documentation for what that group breaks (no NTLM, no Kerberos RC4, no delegation). I do that for `lab-admin` only after I have a second admin path, so I cannot lock myself out of the forest.
- MFA belongs on any real remote access. This lab has no remote access by design. The optional Sentinel path is where I would add Conditional Access, in a tenant I control, for a test user. I do not claim MFA is deployed because I wrote the sentence.
- I unlock any account I locked, I confirm 4624 looks like me, and I revert or I snapshot `post-spray-YYYYMMDD` with the logs already in the SIEM.

### Evidence slot: `scenario-spray-01`

Capture: the correlation rule id and the timestamp window. Include a count only if it is copied from the SIEM query you ran.

Save as: `evidence/scenario-spray-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
