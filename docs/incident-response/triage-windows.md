# Windows triage commands

Read-only commands I run on a lab Windows VM during a case. I save the output off the VM. I do not run these on a machine I do not own.

I start an elevated PowerShell only when a command requires it, and I say so in the notes. The first block works in a normal console.

```powershell
hostname
[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
Get-TimeZone
whoami /all
Get-LocalUser | Select-Object Name, Enabled, LastLogon
Get-LocalGroupMember -Group 'Administrators' | Select-Object Name, ObjectClass
quser
Get-NetTCPConnection -State Listen, Established | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
Get-Process | Select-Object Id, ProcessName, Path | Sort-Object ProcessName
Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object Name, DisplayName, StartType
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User
schtasks /query /fo LIST /v
```

Event export for a window I choose. I replace the start time. I do not leave it as a guess.

```powershell
$start = Get-Date '2026-12-02T15:00:00Z'
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625, 4720, 4732, 4728, 4698, 4769, 1102; StartTime = $start } |
  Select-Object TimeCreated, Id, ProviderName, Message
Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $start } |
  Select-Object TimeCreated, Id, Message
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1, 3, 13; StartTime = $start } -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, Id, Message
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $start } -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, Id, Message
```

Hashes and a copy of a log. I hash before I copy, and I hash the copy after, and both hashes go on the custody form.

```powershell
Get-FileHash -Algorithm SHA256 C:\Windows\System32\winevt\Logs\Security.evtx
Copy-Item C:\Windows\System32\winevt\Logs\Security.evtx C:\Lab\evidence\Security.evtx
Get-FileHash -Algorithm SHA256 C:\Lab\evidence\Security.evtx
```

The copy of an open EVTX sometimes needs `wevtutil epl Security C:\Lab\evidence\Security.evtx`. I use that when `Copy-Item` fails, and I record which command worked.

Registry persistence I actually read:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
```

A missing key is a result. I write "key not present" rather than skipping the line.

I do not dump LSASS. I do not disable Defender to get a tool to run. If a command is not on this page, I have a reason and I write the reason before I run it.
