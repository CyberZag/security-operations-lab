# Playbook: compromised lab account

A lab account is "compromised" in this playbook when I have evidence a password was used, or was likely to have been used, by something other than the person who owns it. Evidence is a log or a person telling me they submitted the password. A phishing score by itself is not that evidence.

## Preparation

I can reset `alice`, `bob`, `carol`, and `svc-files` from a console session on `LAB-DC01` that does not depend on those accounts. `lab-admin` has a break-glass path that is not the same password as the daily admin. I have tested the reset once.

## Detection and analysis

1. Fix the time window in UTC.
2. Pull 4624, 4625, 4771, 4720, 4732, 4728, 4769, and 4672 for the account. 4672 means special privileges were assigned to a new logon. I care about that for `lab-admin` more than for `alice`.
3. Note source addresses, logon types, and workstation names. A 4624 for `alice` from `10.10.10.10` during an exercise I ran is me. A 4624 for `alice` from an address outside the lab is an isolation failure first and an account case second.
4. Check whether the account was added to a privileged group (4732, 4728) or created something (4720).
5. Check the workstation the account uses for a new service, task, or Run key in the same window.

I write the timeline with the template. I do not fill gaps with "then they probably..."

## Containment

1. Disable the account, or reset the password and require a change, from the console session. Disabling is cleaner if I do not need the account during the investigation.
2. If the directory supports it, revoke refresh tokens and active sessions. In a small on-premises lab that may mean "there is no token service, the next logon uses the new password." I write which one is true.
3. Log off sessions I can see with `quser` on the workstation.
4. Do not delete the account. I want the SID stable so the old logs still join.

## Eradication

- Remove group memberships the account should not have.
- Remove inbox forwarding, scheduled tasks, and services created by that account in the window. Each removal is a timeline row, with the event that proved it was there.
- If `svc-files` was the account, rotate its password and plan the move to a gMSA. A service account with an SPN is a Kerberos target. Leaving the password unchanged because "the exercise is over" misses the point.

## Recovery

- Enable the account with a new password that is not the old one and not a password I use anywhere else.
- Confirm a normal 4624 from `LAB-WS01` and no 4624 from `LAB-KALI` unless I am mid-exercise.
- Watch 4625 for that name for the rest of the day. I am looking for a client that still has the old password, which is a lab laptop problem, not a new incident, until the source address says otherwise.

## Lessons learned

How the password left the account owner's control. Which log I lacked. Whether lockout, Protected Users, or LAPS would have changed the path. I write the control I will actually turn on, and I snapshot before I turn it on.
