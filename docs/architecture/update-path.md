# Update path

Lab VMs do not get a default route as part of normal operation. They still need patches. The way I do that is a maintenance window, a proxy that is usually off, and an allowlist. I do not "temporarily bridge Kali" to run `apt`.

## The proxy VM

`LAB-PROXY` at `10.10.10.254` has two NICs:

- NIC 1 on the lab network, address `10.10.10.254/24`, no need for a lab-side default route of its own toward the VMs.
- NIC 2 on a NAT network that the hypervisor provides. This NIC exists only on the proxy.

The proxy runs Squid, or another proxy I can constrain, listening on `10.10.10.254:3128` and only on that address. The allowlist is the package mirrors I actually use:

- The Ubuntu archive and security pocket for the LTS I installed.
- The Kali mirror, only when I am patching Kali, and only from the proxy. Kali itself still has no default route. Its `apt` proxy setting points at `http://10.10.10.254:3128`.
- The Wazuh package repository documented for the version I installed.
- Microsoft update endpoints, if I am patching Windows through the proxy. A Windows VM uses the proxy as a WinHTTP proxy for that window, then I clear the proxy setting.

Everything else is denied. The proxy does not resolve arbitrary browsing into "I will just look this up." If a mirror fails, I add that mirror on purpose, I write it down, and I remove it if I do not need it again.

The proxy VM is powered off when the window ends. A powered-off VM does not route.

## Window procedure

1. Snapshot every VM I am about to patch: `pre-patch-YYYYMMDD`.
2. Power on `LAB-PROXY`. Confirm from a lab VM that there is still no default route, then set the gateway to `10.10.10.254` only on the VM I am patching.
3. Set the proxy environment or the OS proxy to `10.10.10.254:3128`.
4. Patch from the vendor tool: `apt`, Windows Update, or the Wazuh documentation's upgrade steps. I do not pipe `curl` into a shell. If a vendor's documented install is a downloaded script, I download it, I read it, and then I run it.
5. Clear the proxy setting. Remove the default route. Confirm `ip route` or `Get-NetRoute` shows no `0.0.0.0/0`.
6. From the VM, confirm a public address does not answer. The check belongs in evidence slot `roe-isolation-01`.
7. Power off `LAB-PROXY`.
8. Snapshot `post-patch-YYYYMMDD`.

I patch one role at a time. I do not open the window and then run an exercise through it.

## What I refuse to do

- Give `LAB-KALI` a NAT adapter, even for an hour.
- Use the host as a router for the lab subnet.
- Leave the proxy powered on overnight.
- Browse the web from a lab VM during the window. Package mirrors only.

### Evidence slot: `update-proxy-01`

Capture: the proxy allowlist as it exists on the VM, and `ss` or `netstat` showing the listener bound to `10.10.10.254` rather than `0.0.0.0`.

Save as: `evidence/update-proxy-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
