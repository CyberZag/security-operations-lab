# Scenario: an outdated service on the vulnerable host

## Purpose

Metasploitable 2, if that is what I imported onto `LAB-VULN01`, is a collection of old services. I pick one service that my own inventory shows is listening, I follow Rapid7's lab guide for that image, and I practice the defender half: seeing the service in the logs, and then removing the class of risk.

This repository does not ship exploit code and does not name a module with options. The upstream guide is the attack-phase procedure, and it stays on `10.10.10.50`.

## Scope

Source: `LAB-KALI`. Target: `10.10.10.50` only. Snapshot `pre-vuln-YYYYMMDD`. If I am using DVWA instead of Metasploitable, this scenario does not apply and the web scenario does.

## Exercise

1. From the recon scenario, list the listening ports I actually observed on `10.10.10.50`.
2. Choose one. Prefer a service the Rapid7 guide already explains.
3. Follow that guide inside the snapshot. Stop when I have the log evidence I need or when the guide's lab objective is met, whichever I planned before I started.
4. Export logs off the VM before I revert. The SIEM copy is the one that survives the snapshot.

## What I expect in the logs

Depends on the service I picked. I write the expectation down before I start, then I compare.

- An authentication service writes failures to `auth.log` or the service's own log, and the Wazuh agent should ship that file. If the agent does not watch that path, I add a localfile entry and I note it.
- A web service on the image writes an access log. The web rules in this repo apply if the request contains one of their tokens.
- A successful compromise of the guest, in lab terms, often looks like a new process, a new listening port, or a change under `/etc` or the web root. auditd keys `lab_identity`, `lab_ssh`, and `lab_webroot` are the watches I load when I put auditd on this host. Metasploitable may be too old for the same auditd package. If I cannot install auditd without giving the VM a route, I rely on the SIEM agent and the service log, and I say so.
- Sysmon will not exist on this Linux host. I do not look for 4625 here and then conclude the exercise was invisible.

## Detection

I tie the exercise to a concrete rule only when the log line matches one. For a service that does not speak HTTP and does not log to a watched file, the honest result is "no detection fired, and this is the gap." The gap is closed by logging, by removing the service, or by both. I do not write a signature that matches the lab and call the gap closed.

## Hardening

The vulnerable host is not a server I keep. Hardening here means:

- Revert to the snapshot when the exercise is over, so the guest does not stay in an unknown state.
- Prefer DVWA on a current Ubuntu box over an old appliance when I want patches and auditd. The appliance is for the specific lesson.
- On `LAB-WEB01` and `LAB-DC01`, the control is the opposite of this host: current packages, a short list of listening ports, firewall default deny, no default credentials, and no service I cannot name.
- Network placement is the control that makes the old image acceptable at all. It has no route to the home LAN. If that stops being true, I power it off before I do anything else.
- I do not "fix" Metasploitable into a production pattern. I delete it or I keep it powered off between exercises.

### Evidence slot: `scenario-service-01`

Capture: the service name and port from your inventory, the log source you checked, and whether a rule in this repo matched. "No rule matched" is a valid result.

Save as: `evidence/scenario-service-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
