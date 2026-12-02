# OSINT report template

Copy this into the case notes. Delete nothing. Write "not run" or "not observed" when that is the truth. Do not invent subdomains, counts, or breach hits.

The names below the line are placeholders for the fictional exercise. They are not findings.

```text
Title:
Author: Zagros Saeedi
Date (UTC):
Question I am answering:
Target domain:
Why I am allowed to collect on this domain:

Sources consulted
- Source:
  URL or tool:
  Time observed (UTC):

Registration
- Registrar:
- Created:
- Expires:
- Name servers:
- Status:
- Notes:

Certificate transparency
- Names observed (one per line, copied from the source):
- Unexpected names:
- Not run? Why:

Passive DNS
- Records observed:
- Not run? Why:

Subdomain enumeration
- Tool and version:
- Names observed:
- Difference from certificate transparency and from my inventory:

Exposed services
- Source:
- Address, port, reported product, observation time:
- Not run? Why:

People and email
- Pattern observed, or "not observed":
- Addresses I am authorized to list:
- Phishing risk note (defender actions, not a target list):

Breach exposure
- Address checked:
- Source and what it reported:
- Action taken:

Inventory diff
- In public data, missing from inventory:
- In inventory, missing from public data:
- Accepted findings and their expiry:

What I did not look at, and why:
```

## Fictional labels, not results

If I am practicing the form and I have no live domain in front of me, I may type the labels below so the blanks have names. I do not present them as a lookup.

- Organization: Northpier Analytics
- Domain: northpier.example
- Placeholder staff: Morgan Hale, Priya Shah, Jonah Berg
- Placeholder pattern to discuss, not to mail: `first.last@northpier.example`

A report that uses those labels says "fictional exercise" in the first line. A report about a domain I own does not use those labels.
