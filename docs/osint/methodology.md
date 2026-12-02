# OSINT methodology

The worked example name is **Northpier Analytics**. The domain is `northpier.example`. I use it to practice the checklist. I do not expect public data, because the name is not real. When I want a live result, I repeat the same checklist against a domain I registered and I put the output in the evidence slots.

I do this passively. I record what other systems already published. I do not send exploit traffic, and I do not run a port scan of an address I do not own.

## 1. Scope and question

I write one question before I collect anything. For the fictional example the question is: "What would a defender want to know about the public face of Northpier Analytics before a phishing exercise against their own staff, run by them?" For my own domain the question is: "What is on the public internet that I did not put on my asset list?"

I write the domain, the date, and the question at the top of the report template. I stop when the question is answered, not when the tools are.

## 2. Registration and ownership

WHOIS, or the registry's RDAP service, tells me registrar, creation and expiry, name servers, status codes, and sometimes an abuse contact. Privacy services hide the person and still show the registrar and the dates.

For `northpier.example` I expect no real registration. That result is the lesson: a reserved TLD is not a company. I practice reading a live WHOIS record only on a domain I own, and I paste that output into the evidence slot.

What a defender does with the fields:

- Expiry soon, or a recently changed registrar, is a takeover and a fraud question.
- Name servers I do not recognize are an ownership question.
- Status codes such as a lock tell me whether a transfer is even possible. I look up the code in the registry's documentation rather than guessing.

### Evidence slot: `osint-whois-01`

Capture: WHOIS or RDAP for a domain you own, or the response that shows `northpier.example` is not a real delegation. Do not paste a record for a domain you do not own.

Save as: `evidence/osint-whois-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## 3. Certificate transparency

`https://crt.sh/?q=%25.northpier.example` is the query shape. `%25` is an encoded percent, which crt.sh uses as a wildcard. I run the same pattern for a domain I own.

I record, for each name I actually see: the common name or SAN, the issuer, the not-before and not-after dates, and the time I queried. I do not type a list of subdomains from memory and call it a crt.sh result.

A name in certificate transparency means someone issued a certificate for it. It does not mean the host is up, and it does not mean I should connect to it if I do not own it.

### Evidence slot: `osint-crtsh-01`

Capture: the crt.sh result for your domain, saved as the JSON or the page you saw.

Save as: `evidence/osint-crtsh-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## 4. Passive DNS

Passive DNS is a history of resolutions that a sensor already observed. Sources differ. I use the one I have access to, I follow its terms, and I record the source name. I care about record type, value, first seen, and last seen, as the tool reports them.

A new A record pointing at an address I do not operate is an asset-inventory miss. A dangling record is a cleanup task. I describe the class of problem. I do not include a procedure for taking over a dangling name.

## 5. Subdomain enumeration

`amass` and `subfinder` wrap passive sources. Their own documentation is the install and the flags. I point them at a domain I own. A config or a command line that names `northpier.example` is a dry run and should be boring.

I do not add a brute-force wordlist against a domain I do not own. Brute force is not passive, and it is not this exercise.

I diff the tool output against crt.sh and against my own inventory. The value is the difference, not the size of the list.

### Evidence slot: `osint-dns-01`

Capture: the command you ran, the domain you were allowed to query, and the output. If the output is empty, that is the result. Write "empty" only if you saw empty.

Save as: `evidence/osint-dns-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## 6. Exposed services

Shodan and Censys, if I use them, are searches of their databases. I need an account and I follow their terms. I search a domain or an address I own. I record IP, port, the product string they reported, and the timestamp of their observation, which is not the same as the timestamp of my search.

I do not treat a product string as a vulnerability. It is a clue to go check the asset. I do not run a follow-up scan of an address just because it appeared.

Documentation ranges (`203.0.113.0/24` and the other RFC 5737 ranges) are not real targets. I do not look them up and then describe a finding.

## 7. Email patterns and phishing risk

If a domain I own publishes a pattern such as `first.last@domain`, I write the pattern down, because an attacker would use it. The defender actions are the ones in the phishing playbook: DMARC at `reject` when the domain is ready, a watched domain in `seclab-phish`, a place for users to report mail, and no assumption that SPF pass means the name is ours.

I do not generate a list of real people. For the fictional template I use the three placeholder names so the form has a shape. Those addresses are not mailboxes.

## 8. Breach exposure

I check an address I am authorized to check. I record the source, the date of the breach as the source states it, and the type of data the source says was involved. I do not record the password. I rotate credentials that could have been reused, and I look at authentication logs for the account. In this lab those logs are 4624 and 4625 for a `lab.example` user.

## 9. Close the report

I fill the template in [report-template.md](report-template.md). Sections with no observation say "not observed" only after I looked. Sections I did not run say "not run" and why. I do not convert "not run" into a clean bill of health.
