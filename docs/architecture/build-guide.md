# Build guide

I follow this in order. I do not skip the isolation check at the end because the VMs "seem fine." The rules of engagement are in [rules-of-engagement.md](rules-of-engagement.md). Sizes and addresses are in [vm-specs.md](vm-specs.md) and [network-and-ip-plan.md](network-and-ip-plan.md).

## 0. Host preparation

I install one hypervisor and I stick to it. VirtualBox, VMware Workstation, and Proxmox are all capable of this lab. I do not mix a VM created for one of them into another without a reason.

I download ISOs from the publishers listed in the VM spec page. I record the file name and the checksum the publisher published, and I compare. The comparison output goes in an evidence slot when I want to keep it. I do not invent a checksum.

I create a folder for snapshots and I confirm the disk has room for two copies of the Windows VMs. Snapshots are not free.

## 1. Create the isolated network

### VirtualBox

1. Tools, Network Manager, Host-only Networks. Create one. Note the name, usually `vboxnet0`.
2. Set the adapter address to `10.10.10.1` and the mask to `255.255.255.0`.
3. Either disable the DHCP server, or set it to `10.10.10.100`–`10.10.10.150` so it cannot hand out the static server addresses.
4. Do not attach a NAT engine to this network. VirtualBox host-only does not route to the internet by itself. I still confirm later from a guest, because a second adapter on the VM would.

### VMware Workstation

1. Edit, Virtual Network Editor. Create a host-only network. Give the host adapter `10.10.10.1/24`.
2. Disable "Connect a host virtual adapter to this network" only if I do not need the host to reach the SIEM dashboard. I usually leave the host adapter in place so I can open `https://10.10.10.60` from the host, and I make sure the host firewall does not forward that interface to my physical NIC.
3. DHCP off, or the short scope above.
4. No NAT on this network. The NAT network, if I create one at all, is used only by `LAB-PROXY`.

### Proxmox

1. Create a Linux bridge, for example `vmbr1`. Do not enslave a physical NIC to it. That empty bridge is the lab.
2. Give the bridge `10.10.10.1/24` if I want the Proxmox host to reach the dashboard. Do not add a gateway on `vmbr1`.
3. Proxmox firewall: the bridge is not masqueraded. I do not add a NAT rule "to make updates easier." Updates go through `LAB-PROXY`.
4. NIC model virtio, one NIC per lab VM, bridge `vmbr1`.

### Evidence slot: `build-network-01`

Capture: the hypervisor screen that shows the lab network with `10.10.10.1/24` and no uplink.

Save as: `evidence/build-network-01.png`

> Slot empty. Add your own capture. Do not invent command output.

## 2. Create the VMs

For each VM in the spec table:

1. Create the VM with the vCPU, RAM, and disk from the spec page.
2. Attach one NIC on the lab network. Firmware can be BIOS or UEFI. I pick UEFI for the Windows VMs if the ISO supports it, and I stay consistent so snapshots restore cleanly.
3. Do not add a second NIC. The exception is `LAB-PROXY`, later, and I add its NAT NIC only when I am ready to patch.
4. Install the OS from the ISO. Hostname as in the IP plan, in lowercase on Linux (`lab-web01`, `lab-siem01`, `lab-proxy`). Windows computer names: `LAB-DC01`, `LAB-WS01`.
5. During Linux install, set the static address if the installer asks. Otherwise set it immediately after first boot and snapshot.
6. Create a local admin that is not named after a real password I use elsewhere. I store it in a password manager. It does not go in git.
7. Install updates only if I have already built the proxy. Otherwise I snapshot `baseline-clean` first and I patch in a window.
8. Shut down. Snapshot `baseline-clean`.

Metasploitable is an import, not an install. I add the disk, set the NIC to the lab network, boot, and set the address to `10.10.10.50` or reserve that DHCP address. I record the address I actually got if it differs. Default credentials for that image are public and belong only on that VM. I do not reuse them, and I do not paste them into this repository. Rapid7's Metasploitable 2 guide is the source.

## 3. Promote the domain controller

On `LAB-DC01`, after the static address `10.10.10.20/24` is set and the DNS server address is `127.0.0.1`:

1. Install the AD DS role and the management tools.
2. Promote a new forest. Domain name `lab.example`. NetBIOS name `LAB`. I let the cmdlet prompt for the Directory Services Restore Mode password. I do not put that password in a script, and I do not put it in this file.

```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
$params = @{
    DomainName       = 'lab.example'
    DomainNetbiosName = 'LAB'
    InstallDns       = $true
    ForestMode       = 'WinThreshold'
    DomainMode       = 'WinThreshold'
}
Install-ADDSForest @params
```

The server reboots. I log in as `LAB\Administrator` only to finish the build, then I stop using that account for daily work.

3. Confirm the DNS service is running and the zone `lab.example` exists.
4. Create the reverse zone `10.10.10.in-addr.arpa`.
5. Create OUs: `LabUsers`, `LabAdmins`, `LabService`, `LabWorkstations`, `LabServers`.
6. Create users. The password is a prompt, not a literal.

```powershell
New-ADUser -Name 'Alice Example' -SamAccountName 'alice' -UserPrincipalName 'alice@lab.example' -AccountPassword (Read-Host -AsSecureString 'Password for alice') -Enabled $true -Path 'OU=LabUsers,DC=lab,DC=example'
```

I repeat that for `bob` and `carol`. I create a separate admin account, `lab-admin`, in `LabAdmins`, and I add it to Domain Admins. I use `lab-admin` for administration. I do not browse the web as either admin. There is no web to browse. I still do not use the admin account as the daily workstation logon.

7. Optional, for the Kerberos detection: create `svc-files` in `LabService` and set an SPN such as `HOST/files.lab.example`. I do this only so event 4769 has a user service account to look at. The hardening step, later, is to replace that account with a group managed service account and to prefer AES. Microsoft's gMSA documentation is the procedure I follow. I do not put the service account password in git.
8. Time zone `America/Toronto`. W32Time stays the domain hierarchy.
9. Snapshot `dc-forest-built`.

### Evidence slot: `build-dc-01`

Capture: `Get-ADDomain` output showing `lab.example`, and `Get-ADUser -Filter *` showing the lab accounts and no real personal account.

Save as: `evidence/build-dc-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## 4. Join the workstation

On `LAB-WS01`:

1. Address `10.10.10.30/24`. DNS `10.10.10.20`. No default gateway.
2. Confirm `Resolve-DnsName lab-dc01.lab.example` returns `10.10.10.20` before I join. If it does not, I fix DNS. I do not join against a public resolver.
3. Join the domain `lab.example` with `lab-admin`. Reboot.
4. Log on as `alice` for daily use. `alice` is not a local administrator. The hardening script checks that.
5. Move the computer object to `LabWorkstations`.
6. Snapshot `ws-joined`.

### Evidence slot: `build-ws-join-01`

Capture: `systeminfo` or `Get-ComputerInfo` showing the domain `lab.example`, plus `whoami`.

Save as: `evidence/build-ws-join-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## 5. Audit policy, PowerShell logging, and Sysmon

I follow [configs/windows/audit-policy.md](../../configs/windows/audit-policy.md). I put the settings in a GPO linked at the domain, I run `gpupdate /force` on the workstation, and I confirm with `auditpol /get /category:*` on both Windows VMs. English subcategory names are what the hardening script parses.

Script block logging has to be on before the 4104 rules can see anything. I enable it in the same GPO.

Sysmon comes from Microsoft Learn, the Sysinternals package. I check the Authenticode signature with `Get-AuthenticodeSignature` before I install. The config is [configs/sysmon/lab-sysmon.xml](../../configs/sysmon/lab-sysmon.xml). I copy it to `C:\Lab\lab-sysmon.xml` on the guest, not from a shared folder.

```text
sysmon64.exe -accepteula -i C:\Lab\lab-sysmon.xml
```

I confirm the service is running and that event 1 appears in `Microsoft-Windows-Sysmon/Operational` when I start a process. I do not paste a fake event.

### Evidence slot: `sysmon-signature-01`

Capture: `Get-AuthenticodeSignature` for `sysmon64.exe`, status Valid, signer Microsoft.

Save as: `evidence/sysmon-signature-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## 6. Linux web server

On `LAB-WEB01`:

1. Address `10.10.10.40/24`, DNS `10.10.10.20`, no gateway.
2. Install nginx from Ubuntu's repository during a maintenance window, or from a package I already downloaded.
3. Use [configs/nginx/lab-web.conf](../../configs/nginx/lab-web.conf) as the starting vhost. I create a self-signed certificate with `openssl` for `web.lab.example`. The key stays on the VM.
4. The site root is a static page that says it is the lab web server. No real content.
5. Install auditd and load [configs/auditd/lab.rules](../../configs/auditd/lab.rules) with `augenrules --load`. I record `auditctl -l`.
6. The web user is not a sudoer. SSH, if I enable it, allows my key from `10.10.10.0/24` only, and password authentication is off.
7. Snapshot `web-hardened-baseline`.

### Evidence slot: `build-web-01`

Capture: `nginx -t` and `ss -lptn` showing ports 80 and 443 bound to `10.10.10.40`.

Save as: `evidence/build-web-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## 7. Vulnerable target

I pick one.

**DVWA.** During a maintenance window I pull the image the current DVWA documentation names. At the time I wrote this guide the Docker Hub image documented by the project is `vulnerables/web-dvwa`. I confirm that name in the DVWA README before I pull, because image names move. I bind it to the lab address:

```bash
sudo docker run -d --name dvwa --restart unless-stopped -p 10.10.10.50:80:80 vulnerables/web-dvwa
```

Then I remove the default route and power off the proxy. DVWA's own documentation has the initial login and the security level control. I keep the app on `LAB-VULN01`. I do not deploy it on `LAB-WEB01`.

**Metasploitable 2.** Import, lab NIC only, address `10.10.10.50`. I treat every listening port as intentional exposure inside the lab and as a defect to remove during the hardening scenario. I do not connect it to any other network, including for "just one update." The image is old on purpose.

Snapshot `vuln-ready`.

### Evidence slot: `build-vuln-01`

Capture: which target I chose, the address, and the listening ports I observed. My output, not a copy from a blog.

Save as: `evidence/build-vuln-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## 8. SIEM

I follow the current Wazuh single-node quickstart for the version I am installing. I read the steps. I do not pipe an unread script into a shell. The manager address inside agent configs is `10.10.10.60`. A snippet with no secrets is in [configs/wazuh/agent-client.snippet.xml](../../configs/wazuh/agent-client.snippet.xml). Enrollment passwords and client keys stay on the VMs.

Firewall on the SIEM:

- Allow TCP 1514, 1515, 443, and 55000 from `10.10.10.0/24`.
- Do not allow those ports from any other range.
- I open the dashboard from the hypervisor host at `https://10.10.10.60` only.

I install the agent on `LAB-DC01`, `LAB-WS01`, `LAB-WEB01`, and `LAB-VULN01`. I do not also install Winlogbeat on those hosts. If I chose Elastic instead, I install Elasticsearch and Kibana on `LAB-SIEM01`, Winlogbeat and Sysmon on the Windows VMs, and Filebeat on the Linux VMs, and I skip the Wazuh agent. One pipeline.

Local rules from this repo go in the manager's local rules file. I merge [rules/wazuh/local_rules.xml](../../rules/wazuh/local_rules.xml) and I restart the manager. Then I use `wazuh-logtest` with an event I generated, not with an event I typed from memory and called a detection.

### Evidence slot: `build-siem-01`

Capture: the Wazuh version, the agent list, and the manager address each agent is using. No client keys in the capture.

Save as: `evidence/build-siem-01.txt`

> Slot empty. Add your own capture. Do not invent command output.

## 9. Isolation check

From each lab VM that is powered on:

1. `ip route` or `Get-NetRoute -DestinationPrefix 0.0.0.0/0` shows no default route. The proxy is off.
2. A ping or TCP connection to an address outside `10.10.10.0/24` fails.
3. A ping to `10.10.10.20` or another lab host succeeds, so I know the lab network itself works.
4. `Resolve-DnsName` or `getent hosts` for a public name fails, or returns nothing useful, because there is no forwarder.

I save that output as `evidence/roe-isolation-01.txt`. If any check succeeds in reaching the outside, I follow the failure steps in the rules of engagement. I do not start an exercise.

## 10. Snapshot names I actually use

| Snapshot | When |
| --- | --- |
| baseline-clean | OS installed, no lab software yet |
| baseline-logged | Agents, Sysmon, audit policy, and the SIEM are in place |
| pre-`exercise`-YYYYMMDD | Immediately before I start |
| post-`exercise`-YYYYMMDD | After I have exported the logs I want to keep |
| pre-patch-YYYYMMDD | Before a maintenance window |
| isolation-break-YYYYMMDD | Only if a route out appeared |

I revert to the pre-exercise snapshot when the exercise changed the guest and I want the baseline back. I export the SIEM events I care about before I revert, or the lesson disappears with the disk.

## Optional Sentinel path

I do this only after the on-premises pipeline works, and only in a tenant I control. The KQL in `rules/kql/` is written for that path and for a local workspace. Sentinel needs egress from one forwarder, not from every VM. I put that forwarder role on `LAB-SIEM01` during a maintenance window, I use a resource group and a Log Analytics workspace I can delete, and I do not ingest the noisiest process-creation channel until I have filtered it. AZ-104 is the administration side of that work: resource group, RBAC, and the workspace. Writing that down is not a claim that a Sentinel workspace exists.

No workspace ID, no shared key, and no tenant ID belongs in this repository.

### Evidence slot: `build-sentinel-01`

Capture: only if I built this path. The resource group name and the workspace name. No keys.

Save as: `evidence/build-sentinel-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
