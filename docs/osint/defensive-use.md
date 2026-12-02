# How defenders use OSINT

Attack surface management, for me, is a repeating diff between what I think I run and what public sources show about a name I own. OSINT is the public half of that diff. The private half is the inventory: DNS I host, certificates I requested, virtual machines in the lab, and cloud resources in a tenant I control.

## The loop

1. I keep an inventory with an owner for each name. In the lab the inventory is the IP plan. For a domain I register later, the inventory is a table I maintain.
2. On a schedule I can keep, I re-read certificate transparency, passive DNS, and the exposure databases I am allowed to query.
3. I diff. A name in public data and not in the inventory is a finding. A name in the inventory and nowhere in public data may be an internal name, which is fine, or a record I forgot to create.
4. I rank by exposure and by what the name is for. A forgotten VPN name is ahead of a documentation host that returns a static page. I write the reason. I do not copy a generic severity word onto everything.
5. I fix what I own: remove the DNS record, put the host behind the inventory, patch it, or accept it in writing. Acceptance has an expiry.
6. I do not "fix" an asset I do not own. I report it to the owner through a normal contact path if I stumbled onto it, and I stop.

## What public data is good at

- Names I forgot, because a certificate or a DNS history outlives the project.
- Services that were published and then abandoned.
- Mail policy. If I cannot find a DMARC record for a domain I own, the phishing tool's "none" weight is describing my own domain.
- Expiry. A domain or a certificate that lapses is an availability problem and, for a domain, a fraud problem.

## What public data is bad at

- Proving a host is vulnerable. A version string is not an exploitability test.
- Seeing inside the lab. `10.10.10.0/24` should never appear in Shodan. If a lab address or a lab hostname shows up in a public database, isolation failed and I follow the rules of engagement.
- Replacing authentication logs. A breach notification tells me to go read 4624. It does not tell me the logon happened.

## How this connects to the rest of the repo

A lookalike domain that appears in certificate transparency for a name close to one I own becomes a `--watch-domain` value and a line in the phishing playbook. An exposed management port on a host I own becomes a firewall change and a line in the hardening notes, not a scanning trophy. A new mailbox pattern becomes user-reporting guidance, not a list of targets.

### Evidence slot: `osint-asm-01`

Capture: a diff between your inventory and one public source, for a domain you own. Three columns are enough: name, source, in inventory or not.

Save as: `evidence/osint-asm-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
