# Scenario: network recon inside the lab

## Purpose

I want a map of `10.10.10.0/24` that matches the IP plan, and I want to see what that map looks like from the SIEM's point of view. The map is an inventory. It is not permission to go past the lab.

## Scope

Source: `LAB-KALI` at `10.10.10.10`. Targets: the addresses in the IP plan only. Snapshot `pre-recon-YYYYMMDD` first. Isolation check from the rules of engagement before I start.

## Exercise

Host discovery, saved to a file I keep with the case notes:

```bash
nmap -sn 10.10.10.0/24 -oA "$HOME/lab-ping-$(date -u +%Y%m%d)"
```

`-sn` does not scan ports. It answers "which of my lab addresses respond." I compare the responders to the IP plan. A responder I cannot name is a mistake in the plan or a VM I forgot. I fix the inventory. I do not explore it as if it were a new network.

For a service inventory I use Nmap's own documentation for version detection, I keep the target list inside `10.10.10.0/24`, and I write the output under `evidence/` when I want to keep it. I do not run exploit NSE scripts. The vulnerable-service scenario is a separate, narrower exercise against `10.10.10.50`.

## What I expect in the logs

This is a field dictionary, not a capture.

- If the target is Windows and the scan touches ports, the firewall log or Sysmon event 3 can show inbound connections from `10.10.10.10`.
- A discovery that only pings may be almost invisible. That is a useful result. Ping is a weak detection. I do not invent a flood of alerts to make the SIEM look busy.
- On `LAB-WEB01`, a port scan that reaches 443 shows up as connections in the firewall log or in `ss` accounting if I was watching at the time. The web Sigma rules do not fire on a TCP handshake. They fire on HTTP content. I should not "confirm" the web rule with a ping.

## Detection

There is no paging rule in this repo for "any Nmap." The scanner-name rule looks for tool names inside a web log line, which a default Nmap user agent on an HTTP NSE script might produce. If I did not run an HTTP script, that rule should stay quiet. Quiet is correct.

The defender's question is whether I can see `10.10.10.10` talking to hosts it should not talk to. In this lab, Kali is allowed to talk to the lab. The detection that matters is Kali talking anywhere else, which the missing default route is supposed to make impossible. I confirm that with the isolation check, not with a signature.

## Hardening that limits the value of a scan

- No default route, so the scan cannot wander.
- Windows Firewall on, inbound limited to the lab subnet, and on the domain controller limited further to AD ports when I am ready to maintain that list.
- `LAB-WEB01` listens on 80 and 443 only, bound to `10.10.10.40`.
- Services I do not need are not installed. A scan cannot report a port I did not open.
- The SIEM dashboard is not reachable from outside `10.10.10.0/24`.

### Evidence slot: `scenario-nmap-01`

Capture: your `nmap -sn` output and a one-line diff against the IP plan.

Save as: `evidence/scenario-nmap-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
