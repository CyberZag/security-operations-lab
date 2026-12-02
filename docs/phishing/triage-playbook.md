# Phishing triage playbook

I use this when a person, or I, have a message that might be phishing. The scope is a mailbox I am allowed to touch. In the lab that means a synthetic sample or a test mailbox I created. The phases match NIST SP 800-61.

## Preparation

- The parser is installed and `pytest` is green.
- Watched domains are the domains I own, starting with `lab.example`.
- Users in a real deployment would have a place to report mail. In this lab, I am that path. I still practice writing the ticket as if someone else will read it.
- I know how to revoke a session and reset a password for `lab.example`. I have tested that once and I can do it without guessing.
- Containment does not include "click the link to see what happens" on a host I care about. If I need to look at a site, I use a lab VM that has no domain credentials, and only when I am allowed to retrieve that URL. The parser does not do that for me.

## Detection and analysis

1. Preserve the `.eml`. Do not forward it as a fresh message. Forwarding rewrites headers. I save the original.
2. Run `seclab-phish` with the watched domain. Keep the JSON.
3. Read Authentication-Results, From versus Reply-To, and the top Received hop before I read the score.
4. List URLs and attachment names from the report. I do not open the attachment on the workstation that is joined to the domain.
5. If the band is high, or DMARC failed and a second finding is present, I treat it as a suspicious message and I keep going. If the band is low and the only findings are "SPF none" on a newsletter I recognize, I record why I closed it.
6. Optional enrichment, with a key, only for URLs I am willing to send to that service.
7. Check whether anyone reported the same Message-ID, the same sending domain, or the same URL. In the lab this is a short search. I do not invent a campaign size.

The Sigma and KQL phishing rules are in `rules/sigma/email_*.yml` and `rules/kql/email_*.kql`. I enable a scheduled rule only after a hunt on data I actually have.

## Containment

- If credentials were submitted, I reset the lab account, revoke sessions if the directory supports it, and I look for 4624 from a new source. That handoff is the [compromised account playbook](../incident-response/compromised-account.md).
- If an attachment was opened on `LAB-WS01`, I move to the [endpoint playbook](../incident-response/endpoint-malware.md) and I snapshot before I clean anything.
- If nobody opened it, containment is: remove the message from the test mailbox, block the sender domain on the lab mail path if I have one, and keep the `.eml` in the case folder.
- I do not mass-delete mail I have not looked at.

## Eradication and recovery

In the lab I revert a VM that executed something and I rebuild the test mailbox rule that let the message in. On a directory I care about, recovery is a password reset, a review of inbox rules (forwarding is a persistence path), and a check that DMARC policy matches what I think I published.

Eradication is not "the score went down." The score describes one file.

## Lessons learned

I write five lines: what was reported, which finding was useful, which finding was noise, what I would change in the weights or the watched list, and whether a detection rule should exist for the pattern. Weight changes happen in `score.py` with a test update. I do not silently retune so a sample looks better.

## Ticket template

```text
Case:
Reporter:
Received (UTC):
From address:
From display:
Reply-To:
Authentication-Results:
Score and band:
Findings:
Opened by anyone: yes/no/unknown
Credential submitted: yes/no/unknown
Attachment executed: yes/no/unknown
Actions taken:
Evidence path:
```

I leave unknown as unknown.
