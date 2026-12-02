# Rules of engagement and safety

This lab is mine. I run it to practice detection, logging, hardening, and incident handling. The rules below are the boundary. If a step is not clearly inside the boundary, I do not do it.

## Authorization

I authorize testing only on virtual machines I created, on the lab network in [the IP plan](network-and-ip-plan.md), for practice and for this portfolio. I do not have, and I do not imply, authorization from an employer, a school, an ISP, or TMX Group.

## In scope

- The hypervisor host's lab interface, `10.10.10.1`, and the VMs in the IP plan.
- Traffic that stays on `10.10.10.0/24`.
- Synthetic email files in this repository, and `.eml` files I export from a mailbox I control.
- OSINT against `northpier.example` as a paper exercise, or against a domain I registered and own. See [OSINT legal and ethics](../osint/legal-and-ethics.md).
- Optional Microsoft Sentinel only in an Azure tenant I pay for, with no production data.

## Out of scope

- The home LAN, the apartment building, neighbors, public Wi-Fi, and the internet, except the maintenance proxy path in [update path](update-path.md).
- Work, school, and any network I do not own.
- TMX Group, any other company, and any system whose owner has not given me written permission. This repository is not that permission.
- Real customer data, real mailboxes that are not mine, production logs, and credentials I use anywhere else.
- Scanning, spraying, or "just checking" an address because it showed up in a log from outside the lab. If that happens, I stop and I investigate how the lab leaked.

## Isolation rules

1. Every lab VM has one NIC. That NIC is the host-only or internal lab network. Kali, the domain controller, the workstation, the web server, the vulnerable target, and the SIEM do not get a NAT or bridged adapter.
2. Lab VMs do not have a default gateway, except during a maintenance window, when the gateway is `10.10.10.254` and only `10.10.10.254`.
3. The update proxy is powered off outside a maintenance window. It is the only VM that may have a second NIC, and that NIC is the only path toward the internet.
4. Shared folders, guest additions file copy, drag and drop, and the shared clipboard between host and lab guests stay disabled. A lab compromise should not be able to walk onto the host through a convenience feature.
5. IPv6 router advertisements are off on the lab network. I confirm that a lab VM cannot reach a public address over IPv4 or IPv6 before an exercise.
6. DNS for the lab is `LAB-DC01` at `10.10.10.20`. I do not configure a public resolver on a lab VM. A public resolver is a leak even when web browsing fails.

## Before every exercise

1. Read this page again if the exercise is new.
2. Confirm the target address is in `10.10.10.0/24` and the VM name matches the IP plan.
3. Take a snapshot. Name it `pre-<exercise>-YYYYMMDD`.
4. Run the isolation checks and keep the output for the evidence slot. Do not type a result you did not capture.
5. Know how I will stop: revert the snapshot, or disconnect the virtual NIC.

## During an exercise

- Tools stay pointed at the lab. I read the target list before I run a command.
- I use the upstream project's own documentation for Kali, DVWA, Metasploitable, Atomic Red Team, and Wazuh. This repository does not ship exploit code, and I do not add any.
- I do not disable the SIEM, the firewall, or Defender to "make the lab easier" and then forget to turn them back on. If an exercise needs a control relaxed, I write down what I changed and I revert it with the snapshot.
- I do not copy malware samples into the lab. A vulnerable application image, used as its publisher documents, is the intended target. That is not the same as a weaponized payload.
- Passwords are invented for `lab.example`, stored in a password manager, never committed, and never reused from a real account.

## If isolation fails

Stop the exercise. Disconnect the lab NIC on the VM that has a route out. Snapshot the VM with the name `isolation-break-YYYYMMDD` so I can study the configuration later, offline. Remove the route. Power off the proxy. Confirm again that `10.10.10.0/24` has no path to the home LAN. Write what I found in the evidence slot. I do not "see what else it can reach."

## Law

Unauthorized use of a computer system is a criminal offence in Canada. The Criminal Code section I mean is 342.1. I am not a lawyer, and this paragraph is not legal advice. The practical rule is simpler than the statute: I test systems I own, and nothing else.

## What a screenshot in this repo is allowed to mean

A capture shows what my lab did on the day I took it. It does not show a production incident, a client engagement, or work performed for an employer. Empty evidence slots are empty on purpose. I do not fill them with output I did not produce.

### Evidence slot: `roe-isolation-01`

Capture: from `LAB-KALI`, a failed attempt to reach an address outside `10.10.10.0/24`, plus `ip route` showing no default route.

Save as: `evidence/roe-isolation-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
