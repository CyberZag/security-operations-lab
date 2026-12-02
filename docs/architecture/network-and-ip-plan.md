# Network and IP plan

The lab network is `10.10.10.0/24`. That block is inside RFC 1918. Documentation examples that need a public-looking address use `203.0.113.0/24`, `198.51.100.0/24`, or `192.0.2.0/24` from RFC 5737. Those ranges are not the lab, and they are not routed on the internet. The Active Directory domain is `lab.example`. The `.example` TLD is reserved by RFC 2606.

| Address | Name | Role | Gateway | DNS |
| --- | --- | --- | --- | --- |
| 10.10.10.1 | lab host | Hypervisor interface only | n/a | n/a |
| 10.10.10.10 | LAB-KALI | Exercise driver | none | 10.10.10.20 |
| 10.10.10.20 | LAB-DC01 | AD DS and DNS | none | 127.0.0.1 |
| 10.10.10.30 | LAB-WS01 | Domain workstation | none | 10.10.10.20 |
| 10.10.10.40 | LAB-WEB01 | Hardened Linux web server | none | 10.10.10.20 |
| 10.10.10.50 | LAB-VULN01 | DVWA or Metasploitable | none | 10.10.10.20 |
| 10.10.10.60 | LAB-SIEM01 | Wazuh or Elastic | none | 10.10.10.20 |
| 10.10.10.254 | LAB-PROXY | Update proxy, usually off | its other NIC, only while patching | 10.10.10.20 |

Prefix length `/24`. No second subnet until I can explain why the first one is not enough.

## Addressing rules

- DHCP is optional and, if I enable it, the scope is `10.10.10.100` through `10.10.10.150` for short-lived installs only. The servers above use static addresses. A Metasploitable import often boots with DHCP. I reserve `10.10.10.50` for it or I set that address in the guest, and I record which I did.
- I do not put a lab VM on `192.168.0.0/24` or whatever my home router uses. Overlapping the home LAN makes "isolated" a guess.
- IPv6: disable the router advertisement on the virtual switch. Link-local addresses can exist. A default IPv6 route must not.
- The hypervisor firewall, if it has one, does not forward between the lab switch and the physical NIC.

## Name resolution

`LAB-DC01` is the only DNS server the other VMs use. I create a forward lookup zone `lab.example` and I add `A` records for the names in the table. I do not add a forwarder. With no forwarder and no gateway, a lab VM cannot resolve public names, which is what I want.

The reverse zone is `10.10.10.in-addr.arpa`. Kerberos and several Windows logs are easier to read when the reverse lookup matches the forward record.

## Ports I expect to see, and where

These are the listening services I mean to have. Anything else that shows up in a lab scan is something I either just installed or need to shut off.

| Host | TCP ports I expect | Why |
| --- | --- | --- |
| LAB-DC01 | 53, 88, 135, 389, 445, 636, 3268, 3269, plus dynamic RPC | AD DS and DNS. Microsoft documents the full set. |
| LAB-WS01 | 445 to the lab subnet only if file sharing is on. RDP 3389 only if I turned it on with NLA. | A workstation does not need to be a server. |
| LAB-WEB01 | 80 and 443, bound to 10.10.10.40 | The hardened site. |
| LAB-VULN01 | Whatever the chosen image or DVWA binds, on 10.10.10.50 only | This is the host that is allowed to be wrong. |
| LAB-SIEM01 | 1514 and 1515 from the lab subnet, 443 for the dashboard, 55000 for the API | Management from 10.10.10.0/24, not from the home LAN. |
| LAB-PROXY | 3128 on 10.10.10.254, and only when the VM is on | The allowlisted update path. |

Windows Firewall stays enabled on both Windows VMs. A practical lab rule is "inbound allow from `10.10.10.0/24`", which is weaker than a port list and stronger than turning the firewall off. The tighter follow-up is the port list Microsoft publishes for Active Directory, applied on `LAB-DC01`, with the workstation allowed to reach only those ports.

On `LAB-SIEM01` I set UFW default deny incoming, then allow the SIEM ports from `10.10.10.0/24` only. Outbound allow in UFW does not create a route. The missing default route is what keeps the SIEM off the internet. I still do not add a default route "just in case."

## Time

The hypervisor clock is the source. `LAB-DC01` advertises time to domain members. Linux VMs use `chrony` pointed at `10.10.10.20`, or at the hypervisor if the DC is down. I do not use `pool.ntp.org` from a lab VM. Timeline work depends on this. If the DC and the web server disagree by minutes, a detection that joins 4625 to an nginx line will look empty when the events are real.

### Evidence slot: `net-plan-01`

Capture: `ip addr` or `ipconfig /all` from each running VM, showing the address in the table and no default gateway.

Save as: `evidence/net-plan-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

### Evidence slot: `net-dns-01`

Capture: from `LAB-WS01`, `Resolve-DnsName lab-dc01.lab.example` and a failed lookup of a public name.

Save as: `evidence/net-dns-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
