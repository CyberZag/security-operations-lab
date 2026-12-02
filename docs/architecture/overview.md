# Lab architecture

The lab is a small forest and a small web tier on a network that does not route to my home LAN. I built it so I can practice the work a security engineering internship actually contains: getting logs into one place, writing detections I can explain, hardening the same hosts I attacked inside the lab, and writing the incident notes afterward.

```mermaid
flowchart TB
  subgraph hyper [Lab hypervisor]
    direction TB
    nic["Host-only interface 10.10.10.1"]
    subgraph labnet ["Isolated network 10.10.10.0/24"]
      kali["LAB-KALI 10.10.10.10"]
      dc["LAB-DC01 10.10.10.20"]
      ws["LAB-WS01 10.10.10.30"]
      web["LAB-WEB01 10.10.10.40"]
      vuln["LAB-VULN01 10.10.10.50"]
      siem["LAB-SIEM01 10.10.10.60"]
    end
    proxy["LAB-PROXY 10.10.10.254 powered off by default"]
  end
  outside["Home LAN and the internet. Out of scope."]
  kali --- nic
  dc --- nic
  ws --- nic
  web --- nic
  vuln --- nic
  siem --- nic
  proxy --- nic
  proxy -.->|"Maintenance only. Allowlist. Default deny."| outside
```

The dotted line is off unless I have opened a maintenance window. Kali never gets that path. Targets never get that path. The proxy is a separate VM, and it is powered off when I am not patching.

## What each machine is for

| Name | Role |
| --- | --- |
| LAB-KALI | The machine I drive exercises from. Default Kali image. One NIC. |
| LAB-DC01 | Active Directory Domain Services and DNS for `lab.example`. |
| LAB-WS01 | A Windows 10 or 11 workstation joined to `lab.example`. Sysmon and the log shipper live here. |
| LAB-WEB01 | A Linux web server I intend to harden. Nginx, auditd, normal content. |
| LAB-VULN01 | An intentionally vulnerable target. Metasploitable 2, or an Ubuntu host running DVWA. Not both at once unless I have the RAM. |
| LAB-SIEM01 | Wazuh single node. Elastic is the alternative if I choose it instead. One SIEM, so I finish the pipeline. |
| LAB-PROXY | Optional. Squid or a similar allowlisting proxy. Off by default. |

Logging flows toward the SIEM. It does not flow toward the internet.

```mermaid
flowchart LR
  dc["LAB-DC01 Security log"] --> ship["Wazuh agent or Winlogbeat"]
  ws["LAB-WS01 Sysmon and Security log"] --> ship
  web["LAB-WEB01 auditd and nginx"] --> ship
  vuln["LAB-VULN01 service and web logs"] --> ship
  ship --> siem["LAB-SIEM01"]
```

I pick one Windows shipper per host. Running the Wazuh agent and Winlogbeat on the same box doubles the volume and makes counts meaningless.

## Design choices

**Host-only or internal, not bridged.** A bridged VM is on the home LAN. That is the mistake this design exists to avoid. VirtualBox calls the isolated network host-only. VMware calls it host-only. Proxmox uses a Linux bridge with no physical NIC enslaved to it.

**Two web hosts, not one.** `LAB-WEB01` is the host I harden and whose logs I want to look like a small real server. `LAB-VULN01` is where DVWA or Metasploitable runs. Mixing those roles teaches the wrong habit: leaving the vulnerable app on the server I claim is hardened.

**Wazuh as the default SIEM.** The manager, the dashboard, and the agents stay on `10.10.10.0/24`. I do not need an internet path to practice detection. Elastic is the same shape if I already know Beats. Microsoft Sentinel is an optional later path, documented in the log onboarding guide, because it needs a tenant and an egress path and it costs money.

**UTC in the SIEM, Toronto time on the desktop.** I live in Toronto. The VMs use `America/Toronto` so the console matches the clock on the wall. Queries and timelines use UTC. Mixing those up is how a 4625 and a web log stop lining up.

**Snapshots are the rollback plan.** I snapshot before an exercise and I revert after a destructive one. Reverting a lab VM is a valid eradication step in this environment. I still write down what the logs showed, because the snapshot does not preserve the lesson.

## What this page does not claim

I have not published alert counts, pass rates, or a statement that every control is already in place. The build guide is the procedure. The evidence slots are where my own output goes. Until I paste a capture, the slot stays empty.

Related pages: [IP plan](network-and-ip-plan.md), [VM specs](vm-specs.md), [build guide](build-guide.md), [update path](update-path.md), [rules of engagement](rules-of-engagement.md).
