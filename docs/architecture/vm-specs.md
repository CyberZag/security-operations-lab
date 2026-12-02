# VM specs

These sizes fit a single workstation hypervisor if I do not power everything on at once. They are not a claim about a server I own. If a vendor image asks for more disk, I give it more disk. I do not shrink a Windows install below the point where updates fail during the maintenance window.

| VM | vCPU | RAM | Disk | NICs |
| --- | --- | --- | --- | --- |
| LAB-KALI | 2 | 4 GB | 40 GB | 1 lab |
| LAB-DC01 | 2 | 4 GB | 60 GB | 1 lab |
| LAB-WS01 | 2 | 4 GB | 60 GB | 1 lab |
| LAB-WEB01 | 1 | 2 GB | 30 GB | 1 lab |
| LAB-VULN01 | 1 | 2 GB | 20 GB | 1 lab |
| LAB-SIEM01 | 2 | 8 GB | 80 GB | 1 lab |
| LAB-PROXY | 1 | 1 GB | 20 GB | 1 lab, plus 1 NAT only on this VM |

The core set is Kali, the domain controller, the workstation, and the SIEM. That is about 20 GB of RAM with the sizes above. I power `LAB-WEB01` and `LAB-VULN01` on one at a time when the host is tight. The proxy stays off.

## Operating systems

I install from the publisher, not from a random mirror.

- Windows Server: a current evaluation image from the Microsoft Evaluation Center. I record the build number.
- Windows 10 or 11: an evaluation or a license I already own. The workstation is joined to `lab.example`. I do not join it to any other domain.
- Kali: the current installer from kali.org. I verify the download the way the Kali documentation describes.
- Ubuntu Server LTS for `LAB-WEB01`, `LAB-SIEM01`, and `LAB-PROXY`. I record the point release.
- Metasploitable 2: the appliance Rapid7 published, imported as a VM, NIC moved to the lab network. DVWA is the alternative, as a container on `LAB-VULN01`, bound to `10.10.10.50` only.
- Wazuh: the version I install from the current Wazuh documentation. I record the version. I do not write a version number here that I have not actually installed.

## Host settings that matter

- Snapshots or checkpoints enabled. I keep at least `baseline-clean` and `baseline-logged`, plus a pre-exercise snapshot.
- Guest additions or VMware Tools: I may install them for display resolution. I turn off shared folders, drag and drop, and the shared clipboard.
- Time synchronization from the hypervisor: on.
- The lab virtual switch has no uplink.

## Reduced build

If I only have time to bring up part of the lab, the order is:

1. `LAB-DC01` and `LAB-WS01`, because identity and Windows logs are the center of the detection content.
2. `LAB-SIEM01` and the agents, because a detection I cannot see is a draft.
3. `LAB-KALI`, because the exercises need a driver that is not my daily laptop.
4. `LAB-WEB01`, then `LAB-VULN01`.

The Python tools in this repository do not need any of those VMs. I can work on phishing indicators, triage, and IOC classification on the host.

### Evidence slot: `vm-inventory-01`

Capture: the hypervisor's VM list with CPU, RAM, disk, and network name for each lab VM.

Save as: `evidence/vm-inventory-01.png`

> Slot empty. Add your own capture. Do not invent command output.
