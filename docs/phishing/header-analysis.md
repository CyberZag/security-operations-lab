# Email header analysis

I read headers before I read the pitch. The body is where the lure is written. The headers are where the message says which server actually sent it, and whether that server was allowed to.

This page is the field guide for mail I am allowed to hold: a lab sample in `samples/email/`, or a message from a mailbox I control. It is not a procedure for breaking into a mailbox.

## The headers I always extract

| Header | What I use it for |
| --- | --- |
| From | Display name and address. These are not the same field. The display name is not authenticated. |
| Reply-To | Where a reply goes. A mismatch with From is a reason to look harder. |
| Return-Path | Envelope sender. Mailing lists often differ here, so this one is a weak signal alone. |
| Message-ID | Useful in a timeline. Easy to forge. I do not treat it as identity. |
| Date | Compared with the Received times. A Date far from the Received chain is a note, not a conclusion. |
| Received | The path. I read from the top. The top Received header is the one my mail system added, and it is the one I trust most. |
| Authentication-Results | SPF, DKIM, and DMARC as evaluated by a named server. |
| Received-SPF | Fallback when Authentication-Results is missing. |

The parser in this repo extracts those fields. It does not render the message, follow links, or open attachments.

## Received chain

Each hop should name the host that handed the message over and the host that accepted it. I look for:

- A first hop (the top header) that belongs to the mail system I expect.
- A jump from an address that does not match the domain in From.
- A private or documentation address in a header that claims to be a public company. In this lab, `10.10.10.0/24` and `203.0.113.0/24` appear in the synthetic samples on purpose.

Received headers can be forged below the hop my own server added. I do not build a case on a Received line that an untrusted client wrote.

## SPF, DKIM, DMARC

SPF checks whether the sending IP is allowed to send for the envelope domain. DKIM checks a signature over selected headers and the body. DMARC checks whether SPF or DKIM passed in alignment with the domain in the visible From, and it publishes the domain owner's requested policy (`none`, `quarantine`, `reject`).

A pass means the domain that signed or authorized the mail did so. It does not mean the domain is the one the user thinks it is. The synthetic sample `samples/email/lookalike.eml` is built to show that: the From domain is punycode for a confusable of `lab.example`, and the Authentication-Results header says pass for that lookalike domain. A fail means the check did not pass. `none` means there was nothing to check, which is common and not, by itself, proof of phishing.

I treat the results as one input to the score in `src/seclab/phishing/score.py`. The weights are in that file. A short version:

| Result | Weight |
| --- | --- |
| SPF fail | 25 |
| DKIM fail | 25 |
| DMARC fail | 30 |
| softfail or permerror | 10 |
| none, neutral, or a missing result | 5 |
| temperror | 0, and a note to retry |

Passes add nothing. Three missing results score 15, which is still the low band (0–19). I do not page a human on "no DMARC" alone. A lot of small domains never published a record. I do page, in a real queue, on a fail combined with a second indicator. The high band in this tool starts at 50.

## Identity mismatches

- The display name contains an email address at a different domain than the header From.
- The display name contains a watched domain, and the header From is not that domain or a child of it.
- Reply-To is a different domain (weight 15).
- Return-Path is a different domain (weight 10). Lists and forwarders do this. I do not auto-contain on Return-Path alone.

Watched domains are a parameter. The default is `lab.example`. I add a domain when I own it. I do not load a list of domains that belong to someone else and call the result a hunt.

## Lookalike domains

The scorer flags a host that is not the watched domain and not a subdomain of it, when the labels are confusable: digit and letter swaps, a small set of Cyrillic lookalikes, a one-edit difference on a label of similar length, or the watched name glued to the left of another domain (`lab.example.evil.test`). The implementation and the tests are the definition. If this page and the code disagree, the code wins.

## URLs and attachments

The tool records URLs and attachment names. It does not fetch them. Indicators, each scored once so a message full of links does not bury the rest:

| Indicator | Weight |
| --- | --- |
| Raw IP host | 20 |
| Punycode host | 15 |
| TLD on the lab heuristic list | 10 |
| `http` URL whose path looks like a credential form | 10 |
| Visible link text host differs from the href host | 20 |
| Executable or script extension | 25 |
| Document extension hiding a dangerous extension | 20 |
| Macro-enabled Office | 15 |
| Disk image | 15 |
| HTML or SVG attachment | 10 |
| Archive | 5 |
| Urgency phrase in the subject | 5 |

The TLD list is a heuristic (`zip`, `mov`, `xyz`, and a few others in the source). It will flag legitimate sites. I remove a TLD the lab actually uses rather than ignoring the finding class.

The score stops at 100. Findings above the cap are still listed. The band is low below 20, medium from 20 to 49, and high from 50 to 100.

Attachment names lie. The tool does not inspect bytes. A renamed file can look safe, and a scary name can be a text file. I say that in the report so I do not treat the score as a malware verdict.

## What I do not conclude from headers

- A pass is not "this is safe."
- A high score is not "this is an incident." It is a reason to open the playbook.
- A sample in this repository is synthetic even when the score is 100. The unit tests lock that behavior. They are not a count of phish I received.
