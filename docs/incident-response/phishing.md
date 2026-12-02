# Playbook: phishing

NIST phases, aimed at a message and the account that received it. Header mechanics and the parser live in [the phishing triage playbook](../phishing/triage-playbook.md). This page is the case around that report.

## Preparation

Parser installed. Watched domain list current. I know which lab mailbox is in play. I have a blank chain-of-custody row ready for the `.eml` file.

## Detection and analysis

1. Save the original `.eml`. Hash it with `Get-FileHash` or `sha256sum` and write the hash on the custody form before I copy it again.
2. Run `seclab-phish`. Attach the JSON to the case. The score is a heuristic.
3. Read SPF, DKIM, DMARC, the top Received hop, Reply-To, and the link and attachment findings.
4. Determine whether a person submitted credentials or opened a file. Unknown stays unknown.
5. Search the lab SIEM for the sender domain, the source IP, and the recipient account in the same hour. I record the query. I do not record a hit I did not see.

## Containment

- Message not opened: remove it from the test mailbox, keep the `.eml`, stop.
- Credentials submitted: go to the [compromised account](compromised-account.md) playbook. Do not stop at "I reset the password" if a session is still valid.
- Attachment opened on `LAB-WS01`: snapshot, then the [endpoint](endpoint-malware.md) playbook. Do not log on to that VM as `lab-admin` while I am looking.

## Eradication

- Lab mailbox rule or filter that dropped the message, if I have a mail server in the lab. If I do not, I write "no mail server in the lab" and I do not invent a block list.
- If the message created a forwarding rule in a mailbox I control, I remove the rule and I record the forwarder address.

## Recovery

The mailbox is usable again. The account password is the new one if I reset it. I send a short note to myself describing what to report next time. I do not send that note to anyone whose mailbox I do not own.

## Lessons learned

Which finding was useful. Which weight I would change, with a test to match. Whether `email_high_band.yml` should be a scheduled rule or stay a hunt. I update the detection catalog only with a lab reason.
