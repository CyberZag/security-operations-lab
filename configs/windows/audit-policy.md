# Windows audit policy for the lab

Apply this on LAB-DC01 with a GPO linked to the domain, then confirm the
workstation actually received it (`gpresult /h C:\Lab\gpresult.html`).
Commands below are defensive configuration of a forest you built.

Run them from an elevated prompt on the domain controller. They do not
belong on a machine outside the lab.

```text
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Logoff" /success:enable /failure:enable
auditpol /set /subcategory:"Account Lockout" /success:enable /failure:enable
auditpol /set /subcategory:"Special Logon" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
```

Also enable, by GPO:

- Computer Configuration, Administrative Templates, System, Audit Process Creation: Include command line in process creation events.
- Turn on PowerShell Script Block Logging.
- Turn on PowerShell Module Logging for Microsoft.PowerShell.* if you can store the volume. Module logging is noisy. Script block logging is the one the 4104 rules need.

The names above are the English auditpol labels. A localized Windows install uses translated subcategory names. `Get-LabHardeningReport.ps1` expects the English labels when it parses `auditpol` output.

### Evidence slot: `audit-policy-01`

Capture: `auditpol /get /category:*` after the GPO applies, from LAB-DC01 and from LAB-WS01.

Save as: `evidence/audit-policy-01.txt`

> Slot empty. Add your own capture. Do not invent command output.
