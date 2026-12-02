<#
.SYNOPSIS
    Read-only hardening report for a Windows lab VM.

.DESCRIPTION
    Collects firewall, route, SMB, authentication, logging, and local admin
    facts from the machine where you run it. The script does not change
    settings. A Pass means the lab baseline in this file matched. It is not
    a CIS certification, and it is not an authorization to attack anything.

    Run it on LAB-DC01 and LAB-WS01 from an elevated PowerShell window.
    Some checks return Error when the command is missing or access is denied.
    That is a gap in the collection, not a fabricated Pass.

.PARAMETER OutputPath
    Optional path for a JSON copy of the report.

.PARAMETER StandardAccount
    Day-to-day lab account names that should not be local administrators.
    The default is alice, bob, and carol.

.PARAMETER PassThru
    Emit the report object even when OutputPath is set.

.EXAMPLE
    .\Get-LabHardeningReport.ps1 -OutputPath C:\Lab\hardening.json

.NOTES
    Lab baseline only. Compare the targets with the CIS benchmark for the
    Windows build you installed. English auditpol labels are required.
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [string[]]$StandardAccount = @('alice', 'bob', 'carol'),
    [switch]$PassThru
)

function Get-LabCheckResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,
        [Parameter(Mandatory = $true)]
        [ValidateSet('Pass', 'Fail', 'Review', 'Error')]
        [string]$Status,
        [string]$Evidence = '',
        [string]$Recommendation = ''
    )
    [pscustomobject]@{
        Name           = $Name
        Status         = $Status
        Evidence       = $Evidence
        Recommendation = $Recommendation
    }
}

function ConvertTo-LabBoolean {
    [CmdletBinding()]
    param($Value)
    if ($null -eq $Value) {
        return $null
    }
    if ($Value -is [bool]) {
        return $Value
    }
    $text = $Value.ToString()
    if ($text -eq 'True' -or $text -eq '1') {
        return $true
    }
    if ($text -eq 'False' -or $text -eq '0') {
        return $false
    }
    return $null
}

function Get-LabAccountLeaf {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Member
    )
    $leaf = ($Member -split '\\')[-1]
    return $leaf.Trim()
}

function Test-LabFirewallState {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [psobject[]]$Profiles
    )
    if ($null -eq $Profiles -or $Profiles.Count -eq 0) {
        return Get-LabCheckResult -Name 'Firewall profiles' -Status 'Error' -Evidence 'No firewall profile data was supplied.' -Recommendation 'Collect Domain, Private, and Public from Get-NetFirewallProfile.'
    }
    $expected = @('Domain', 'Private', 'Public')
    $names = @($Profiles | ForEach-Object { [string]$_.Name })
    $missing = @($expected | Where-Object { $_ -notin $names })
    $disabled = @($Profiles | Where-Object { (ConvertTo-LabBoolean -Value $_.Enabled) -ne $true })
    if ($disabled.Count -gt 0) {
        $disabledNames = ($disabled | ForEach-Object { $_.Name }) -join ', '
        return Get-LabCheckResult -Name 'Firewall profiles' -Status 'Fail' -Evidence "Disabled: $disabledNames" -Recommendation 'Enable Domain, Private, and Public. Allow only the lab subnet.'
    }
    if ($missing.Count -gt 0) {
        $missingNames = $missing -join ', '
        return Get-LabCheckResult -Name 'Firewall profiles' -Status 'Review' -Evidence "Not listed: $missingNames" -Recommendation 'Confirm all three profiles exist and are enabled.'
    }
    return Get-LabCheckResult -Name 'Firewall profiles' -Status 'Pass' -Evidence 'Domain, Private, and Public are enabled.' -Recommendation 'Keep inbound limited to the lab subnet.'
}

function Test-LabDefaultRoute {
    [CmdletBinding()]
    param([string[]]$Gateway)
    if ($null -eq $Gateway) {
        return Get-LabCheckResult -Name 'Default route' -Status 'Error' -Evidence 'Route data was not collected.' -Recommendation 'Run Get-NetRoute -DestinationPrefix 0.0.0.0/0 on the lab VM.'
    }
    $present = @($Gateway | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($present.Count -eq 0) {
        return Get-LabCheckResult -Name 'Default route' -Status 'Pass' -Evidence 'No default gateway is configured.' -Recommendation 'Leave it that way outside a maintenance window. See docs/architecture/update-path.md.'
    }
    $listed = $present -join ', '
    return Get-LabCheckResult -Name 'Default route' -Status 'Review' -Evidence "Gateway: $listed" -Recommendation 'A lab VM should use 10.10.10.254 only while patching, then the route should be removed.'
}

function Test-LabSmb1State {
    [CmdletBinding()]
    param(
        [object]$FeatureEnabled,
        [object]$ServerProtocolEnabled
    )
    $feature = ConvertTo-LabBoolean -Value $FeatureEnabled
    $protocol = ConvertTo-LabBoolean -Value $ServerProtocolEnabled
    if ($null -eq $feature -and $null -eq $protocol) {
        return Get-LabCheckResult -Name 'SMBv1' -Status 'Error' -Evidence 'Neither the optional feature nor the server protocol was collected.' -Recommendation 'Collect Get-WindowsOptionalFeature SMB1Protocol and Get-SmbServerConfiguration.'
    }
    $enabled = @()
    if ($feature -eq $true) { $enabled += 'optional feature' }
    if ($protocol -eq $true) { $enabled += 'server protocol' }
    if ($enabled.Count -gt 0) {
        $which = $enabled -join ', '
        return Get-LabCheckResult -Name 'SMBv1' -Status 'Fail' -Evidence "Enabled: $which" -Recommendation 'Disable SMBv1. The lab does not need it.'
    }
    if ($null -eq $feature -or $null -eq $protocol) {
        return Get-LabCheckResult -Name 'SMBv1' -Status 'Review' -Evidence 'One of the two SMBv1 signals was missing. The signal that was collected is off.' -Recommendation 'Re-run elevated so both signals are collected.'
    }
    return Get-LabCheckResult -Name 'SMBv1' -Status 'Pass' -Evidence 'The optional feature and the server protocol are off.' -Recommendation 'Leave SMBv1 disabled.'
}

function Test-LabSmbSigning {
    [CmdletBinding()]
    param(
        [object]$RequireSecuritySignature,
        [object]$EnableSecuritySignature
    )
    $require = ConvertTo-LabBoolean -Value $RequireSecuritySignature
    $enable = ConvertTo-LabBoolean -Value $EnableSecuritySignature
    if ($null -eq $require -and $null -eq $enable) {
        return Get-LabCheckResult -Name 'SMB signing' -Status 'Error' -Evidence 'SMB signing settings were not collected.' -Recommendation 'Read RequireSecuritySignature from Get-SmbServerConfiguration.'
    }
    if ($require -eq $true) {
        return Get-LabCheckResult -Name 'SMB signing' -Status 'Pass' -Evidence 'RequireSecuritySignature is true.' -Recommendation 'Keep signing required on the lab file shares and the domain controller.'
    }
    if ($enable -eq $true) {
        return Get-LabCheckResult -Name 'SMB signing' -Status 'Review' -Evidence 'Signing is enabled but not required.' -Recommendation 'Require SMB signing after you confirm the lab clients support it.'
    }
    return Get-LabCheckResult -Name 'SMB signing' -Status 'Fail' -Evidence 'SMB signing is not required.' -Recommendation 'Set RequireSecuritySignature. Do this in the lab before you call the host hardened.'
}

function Test-LabGuestAccount {
    [CmdletBinding()]
    param([object]$Enabled)
    $state = ConvertTo-LabBoolean -Value $Enabled
    if ($null -eq $state) {
        return Get-LabCheckResult -Name 'Guest account' -Status 'Error' -Evidence 'Guest account state was not collected.' -Recommendation 'Read Get-LocalUser -Name Guest.'
    }
    if ($state) {
        return Get-LabCheckResult -Name 'Guest account' -Status 'Fail' -Evidence 'The Guest account is enabled.' -Recommendation 'Disable the Guest account.'
    }
    return Get-LabCheckResult -Name 'Guest account' -Status 'Pass' -Evidence 'The Guest account is disabled.' -Recommendation 'Leave the Guest account disabled.'
}

function Test-LabNtlmCompatibility {
    [CmdletBinding()]
    param(
        [object]$Level,
        [bool]$ValuePresent
    )
    if (-not $ValuePresent) {
        return Get-LabCheckResult -Name 'NTLM compatibility' -Status 'Review' -Evidence 'LmCompatibilityLevel is not set. Current Windows defaults to 3, which sends NTLMv2 only.' -Recommendation 'Set LmCompatibilityLevel to 5 in the lab after you confirm the lab clients still authenticate. Target: send NTLMv2 and refuse LM and NTLM.'
    }
    $number = 0
    if (-not [int]::TryParse($Level.ToString(), [ref]$number)) {
        return Get-LabCheckResult -Name 'NTLM compatibility' -Status 'Error' -Evidence "Could not parse LmCompatibilityLevel value $Level." -Recommendation 'Read the Lsa registry value again.'
    }
    if ($number -ge 5) {
        return Get-LabCheckResult -Name 'NTLM compatibility' -Status 'Pass' -Evidence "LmCompatibilityLevel is $number." -Recommendation 'Keep level 5 unless a lab host genuinely cannot authenticate, and record that exception.'
    }
    if ($number -ge 3) {
        return Get-LabCheckResult -Name 'NTLM compatibility' -Status 'Review' -Evidence "LmCompatibilityLevel is $number. The client sends NTLMv2, and weaker inbound authentication may still be accepted." -Recommendation 'Move to 5 when the lab clients are ready.'
    }
    return Get-LabCheckResult -Name 'NTLM compatibility' -Status 'Fail' -Evidence "LmCompatibilityLevel is $number." -Recommendation 'Do not send LM or NTLMv1. Use 3 as a minimum and 5 as the lab target.'
}

function Test-LabWdigest {
    [CmdletBinding()]
    param(
        [object]$RegistryValue,
        [bool]$ValuePresent
    )
    if (-not $ValuePresent) {
        return Get-LabCheckResult -Name 'WDigest' -Status 'Review' -Evidence 'UseLogonCredential is not set. On current Windows the default is not to store cleartext credentials.' -Recommendation 'Set the value to 0 so the choice is explicit on this VM.'
    }
    $state = ConvertTo-LabBoolean -Value $RegistryValue
    if ($state -eq $true) {
        return Get-LabCheckResult -Name 'WDigest' -Status 'Fail' -Evidence 'UseLogonCredential is 1.' -Recommendation 'Set UseLogonCredential to 0. The lab does not need cleartext credentials in memory.'
    }
    if ($state -eq $false) {
        return Get-LabCheckResult -Name 'WDigest' -Status 'Pass' -Evidence 'UseLogonCredential is 0.' -Recommendation 'Leave WDigest credential storage off.'
    }
    return Get-LabCheckResult -Name 'WDigest' -Status 'Error' -Evidence "Unrecognized UseLogonCredential value $RegistryValue." -Recommendation 'Expect 0 or 1.'
}

function Test-LabAutoRun {
    [CmdletBinding()]
    param(
        [object]$NoDriveTypeAutoRun,
        [bool]$ValuePresent
    )
    if (-not $ValuePresent) {
        return Get-LabCheckResult -Name 'AutoRun' -Status 'Review' -Evidence 'NoDriveTypeAutoRun is not set.' -Recommendation 'Set it to 255 to disable AutoRun for all drive types in the lab.'
    }
    $number = 0
    if (-not [int]::TryParse($NoDriveTypeAutoRun.ToString(), [ref]$number)) {
        return Get-LabCheckResult -Name 'AutoRun' -Status 'Error' -Evidence "Could not parse NoDriveTypeAutoRun value $NoDriveTypeAutoRun." -Recommendation 'Read the Explorer policy value again.'
    }
    if ($number -eq 255) {
        return Get-LabCheckResult -Name 'AutoRun' -Status 'Pass' -Evidence 'NoDriveTypeAutoRun is 255.' -Recommendation 'Leave AutoRun disabled.'
    }
    return Get-LabCheckResult -Name 'AutoRun' -Status 'Review' -Evidence "NoDriveTypeAutoRun is $number, which does not disable every drive type." -Recommendation 'Use 255 unless you have a lab reason to allow a specific drive type.'
}

function Test-LabScriptBlockLogging {
    [CmdletBinding()]
    param(
        [object]$Enabled,
        [bool]$ValuePresent
    )
    $state = ConvertTo-LabBoolean -Value $Enabled
    if ($ValuePresent -and $state -eq $true) {
        return Get-LabCheckResult -Name 'PowerShell script block logging' -Status 'Pass' -Evidence 'EnableScriptBlockLogging is 1.' -Recommendation 'Keep 4104 logging on. The PowerShell detection rules depend on it.'
    }
    $evidence = 'Script block logging is off or the policy value is missing.'
    return Get-LabCheckResult -Name 'PowerShell script block logging' -Status 'Fail' -Evidence $evidence -Recommendation 'Enable script block logging by policy before you test the 4104 rules.'
}

function Test-LabModuleLogging {
    [CmdletBinding()]
    param(
        [object]$Enabled,
        [bool]$ValuePresent
    )
    $state = ConvertTo-LabBoolean -Value $Enabled
    if ($ValuePresent -and $state -eq $true) {
        return Get-LabCheckResult -Name 'PowerShell module logging' -Status 'Pass' -Evidence 'EnableModuleLogging is 1.' -Recommendation 'Watch the log volume. Module logging is noisier than script block logging.'
    }
    return Get-LabCheckResult -Name 'PowerShell module logging' -Status 'Review' -Evidence 'Module logging is off or the policy value is missing.' -Recommendation 'Enable it if the lab disk can hold it. Script block logging is the required control.'
}

function Test-LabRdpState {
    [CmdletBinding()]
    param(
        [object]$RemoteDesktopDenied,
        [object]$NetworkLevelAuthentication
    )
    $denied = ConvertTo-LabBoolean -Value $RemoteDesktopDenied
    $nla = ConvertTo-LabBoolean -Value $NetworkLevelAuthentication
    if ($null -eq $denied -and $null -eq $nla) {
        return Get-LabCheckResult -Name 'Remote desktop' -Status 'Error' -Evidence 'Remote desktop settings were not collected.' -Recommendation 'Read fDenyTSConnections and UserAuthentication.'
    }
    if ($denied -eq $true) {
        return Get-LabCheckResult -Name 'Remote desktop' -Status 'Pass' -Evidence 'Remote desktop connections are denied.' -Recommendation 'If you turn RDP on inside the lab, require NLA and allow it only from 10.10.10.0/24.'
    }
    if ($nla -eq $true) {
        return Get-LabCheckResult -Name 'Remote desktop' -Status 'Pass' -Evidence 'Remote desktop is allowed and NLA is required.' -Recommendation 'Restrict the firewall rule to 10.10.10.0/24.'
    }
    if ($nla -eq $false) {
        return Get-LabCheckResult -Name 'Remote desktop' -Status 'Fail' -Evidence 'Remote desktop is allowed and NLA is not required.' -Recommendation 'Require NLA, or turn Remote Desktop off.'
    }
    return Get-LabCheckResult -Name 'Remote desktop' -Status 'Review' -Evidence 'NLA was not collected.' -Recommendation 'Read UserAuthentication under the RDP-Tcp WinStation key.'
}

function Test-LabLlmnr {
    [CmdletBinding()]
    param(
        [object]$EnableMulticast,
        [bool]$ValuePresent
    )
    if (-not $ValuePresent) {
        return Get-LabCheckResult -Name 'LLMNR' -Status 'Fail' -Evidence 'EnableMulticast is not set. The Windows default leaves LLMNR on.' -Recommendation 'Set EnableMulticast to 0 on the lab Windows VMs after you have finished any name-resolution exercise, and keep the VMs on the host-only network either way.'
    }
    $state = ConvertTo-LabBoolean -Value $EnableMulticast
    if ($state -eq $false) {
        return Get-LabCheckResult -Name 'LLMNR' -Status 'Pass' -Evidence 'EnableMulticast is 0.' -Recommendation 'Leave LLMNR off.'
    }
    if ($state -eq $true) {
        return Get-LabCheckResult -Name 'LLMNR' -Status 'Fail' -Evidence 'EnableMulticast is 1.' -Recommendation 'Turn LLMNR off unless this VM is in the middle of a logged lab exercise.'
    }
    return Get-LabCheckResult -Name 'LLMNR' -Status 'Error' -Evidence "Unrecognized EnableMulticast value $EnableMulticast." -Recommendation 'Expect 0 or 1.'
}

function Test-LabDefenderRealtime {
    [CmdletBinding()]
    param([object]$Enabled)
    $state = ConvertTo-LabBoolean -Value $Enabled
    if ($null -eq $state) {
        return Get-LabCheckResult -Name 'Microsoft Defender real-time protection' -Status 'Review' -Evidence 'Real-time protection state was not collected.' -Recommendation 'On Windows, read Get-MpComputerStatus. A lab Linux host will not have this cmdlet.'
    }
    if ($state) {
        return Get-LabCheckResult -Name 'Microsoft Defender real-time protection' -Status 'Pass' -Evidence 'RealTimeProtectionEnabled is true.' -Recommendation 'Leave real-time protection on. Do not add a folder exclusion for the whole lab disk.'
    }
    return Get-LabCheckResult -Name 'Microsoft Defender real-time protection' -Status 'Fail' -Evidence 'RealTimeProtectionEnabled is false.' -Recommendation 'Turn real-time protection back on before the next exercise.'
}

function Test-LabLocalAdministratorMembership {
    [CmdletBinding()]
    param(
        [string[]]$Members,
        [string[]]$StandardAccount = @('alice', 'bob', 'carol'),
        [bool]$Collected = $true
    )
    if (-not $Collected) {
        return Get-LabCheckResult -Name 'Local administrators' -Status 'Error' -Evidence 'Local administrators were not collected.' -Recommendation 'Run Get-LocalGroupMember -Group Administrators from an elevated session.'
    }
    $safeMembers = @($Members | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $listed = if ($safeMembers.Count -eq 0) { '(empty)' } else { $safeMembers -join ', ' }
    $leaves = @($safeMembers | ForEach-Object { Get-LabAccountLeaf -Member $_ })
    $standardHit = @($leaves | Where-Object { $StandardAccount -contains $_ -or $_ -eq 'Guest' })
    if ($standardHit.Count -gt 0) {
        $who = ($standardHit | Select-Object -Unique) -join ', '
        return Get-LabCheckResult -Name 'Local administrators' -Status 'Fail' -Evidence "Members: $listed. Matched: $who." -Recommendation 'Day-to-day lab users and Guest do not belong in Administrators.'
    }
    $unexpected = @($leaves | Where-Object { $_ -ne 'Administrator' })
    if ($safeMembers.Count -eq 0 -or $unexpected.Count -gt 0) {
        return Get-LabCheckResult -Name 'Local administrators' -Status 'Review' -Evidence "Members: $listed." -Recommendation 'The lab target is the built-in Administrator only, managed with Windows LAPS. Domain Admins in this group is the Windows default on a domain member and is the item to remove once the domain is built.'
    }
    return Get-LabCheckResult -Name 'Local administrators' -Status 'Pass' -Evidence "Members: $listed." -Recommendation 'Confirm the remaining account is the built-in Administrator and that you do not use it for daily logon.'
}

function ConvertFrom-LabAuditPol {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text
    )
    $map = @{}
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^\s{2,}(.+?)\s{2,}(Success and Failure|Success|Failure|No Auditing)\s*$') {
            $map[$Matches[1].Trim()] = $Matches[2]
        }
    }
    return $map
}

function Test-LabAuditPolicy {
    [CmdletBinding()]
    param([hashtable]$Settings)
    $required = @(
        'Logon',
        'Account Lockout',
        'User Account Management',
        'Security Group Management',
        'Process Creation',
        'Kerberos Authentication Service',
        'Kerberos Service Ticket Operations'
    )
    if ($null -eq $Settings -or $Settings.Count -eq 0) {
        return Get-LabCheckResult -Name 'Audit policy' -Status 'Error' -Evidence 'No audit subcategories were parsed.' -Recommendation 'This parser expects English output from auditpol /get /category:*.'
    }
    $missing = @()
    $disabled = @()
    $partial = @()
    foreach ($name in $required) {
        if (-not $Settings.ContainsKey($name)) {
            $missing += $name
            continue
        }
        $value = [string]$Settings[$name]
        if ($value -eq 'No Auditing') {
            $disabled += $name
        }
        elseif ($value -ne 'Success and Failure') {
            $partial += $name
        }
    }
    $evidence = "Missing: $($missing -join ', '). No auditing: $($disabled -join ', '). Partial: $($partial -join ', ')."
    if ($disabled.Count -gt 0) {
        return Get-LabCheckResult -Name 'Audit policy' -Status 'Fail' -Evidence $evidence -Recommendation 'Enable success and failure for the subcategories in configs/windows/audit-policy.md.'
    }
    if ($missing.Count -gt 0 -or $partial.Count -gt 0) {
        return Get-LabCheckResult -Name 'Audit policy' -Status 'Review' -Evidence $evidence -Recommendation 'Success-only is not enough for logon or Kerberos failures. Missing names usually mean a localized Windows install or a partial auditpol dump.'
    }
    return Get-LabCheckResult -Name 'Audit policy' -Status 'Pass' -Evidence 'The required English subcategories are Success and Failure.' -Recommendation 'Confirm the workstation received the same GPO.'
}

function ConvertFrom-LabNetAccountPolicy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text
    )
    $result = @{
        MinimumLength    = $null
        LockoutThreshold = $null
    }
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match 'Minimum password length:\s+(\d+)') {
            $result.MinimumLength = [int]$Matches[1]
        }
        elseif ($line -match 'Lockout threshold:\s+Never') {
            $result.LockoutThreshold = 0
        }
        elseif ($line -match 'Lockout threshold:\s+(\d+)') {
            $result.LockoutThreshold = [int]$Matches[1]
        }
    }
    return $result
}

function Test-LabPasswordPolicy {
    [CmdletBinding()]
    param(
        [object]$MinimumLength,
        [object]$LockoutThreshold
    )
    if ($null -eq $MinimumLength -and $null -eq $LockoutThreshold) {
        return Get-LabCheckResult -Name 'Password and lockout policy' -Status 'Error' -Evidence 'net accounts output was not parsed.' -Recommendation 'On a domain member, also read the domain GPO. Local net accounts is not the domain policy.'
    }
    $notes = @()
    $status = 'Pass'
    if ($null -eq $MinimumLength) {
        $status = 'Error'
        $notes += 'Minimum length was not parsed.'
    }
    elseif ([int]$MinimumLength -lt 8) {
        $status = 'Fail'
        $notes += "Minimum length is $MinimumLength."
    }
    elseif ([int]$MinimumLength -lt 14) {
        if ($status -eq 'Pass') { $status = 'Review' }
        $notes += "Minimum length is $MinimumLength. The lab target is 14 or more."
    }
    else {
        $notes += "Minimum length is $MinimumLength."
    }
    if ($null -eq $LockoutThreshold) {
        if ($status -eq 'Pass') { $status = 'Review' }
        $notes += 'Lockout threshold was not parsed.'
    }
    elseif ([int]$LockoutThreshold -eq 0) {
        $status = 'Fail'
        $notes += 'Lockout threshold is Never.'
    }
    elseif ([int]$LockoutThreshold -gt 10) {
        if ($status -eq 'Pass') { $status = 'Review' }
        $notes += "Lockout threshold is $LockoutThreshold, which is loose for this lab."
    }
    else {
        $notes += "Lockout threshold is $LockoutThreshold."
    }
    $evidence = ($notes -join ' ') + ' Complexity is not visible in net accounts. Confirm the domain GPO. On a domain member this local output may be the wrong scope.'
    $recommendation = 'Lab target: minimum length 14, lockout between 1 and 10, complexity on, checked against the domain policy. This script is not a CIS certification.'
    return Get-LabCheckResult -Name 'Password and lockout policy' -Status $status -Evidence $evidence -Recommendation $recommendation
}

function Test-LabUpdateService {
    [CmdletBinding()]
    param([string]$ServiceStatus)
    if ([string]::IsNullOrWhiteSpace($ServiceStatus)) {
        return Get-LabCheckResult -Name 'Windows Update service' -Status 'Review' -Evidence 'The service status was not collected.' -Recommendation 'Read the wuauserv service. In this lab, updates happen on the maintenance path and the VM has no default route the rest of the time.'
    }
    return Get-LabCheckResult -Name 'Windows Update service' -Status 'Review' -Evidence "wuauserv is $ServiceStatus." -Recommendation 'Running or stopped can both be right. Running with no default route does not patch the VM. Stopped during an exercise avoids surprise downloads. See docs/architecture/update-path.md.'
}

function Get-LabRegistryValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$ValueName
    )
    try {
        $item = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        return [pscustomobject]@{ Found = $false; Value = $null; Error = $_.Exception.Message }
    }
    $names = @($item.PSObject.Properties.Name)
    if ($names -contains $ValueName) {
        return [pscustomobject]@{ Found = $true; Value = $item.$ValueName; Error = $null }
    }
    return [pscustomobject]@{ Found = $false; Value = $null; Error = $null }
}

function Get-LabFirewallCheck {
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name 'Get-NetFirewallProfile' -ErrorAction SilentlyContinue)) {
        return Get-LabCheckResult -Name 'Firewall profiles' -Status 'Error' -Evidence 'Get-NetFirewallProfile is not available on this host.' -Recommendation 'Run this check on Windows.'
    }
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object -Property Name, Enabled)
        return Test-LabFirewallState -Profiles $profiles
    }
    catch {
        return Get-LabCheckResult -Name 'Firewall profiles' -Status 'Error' -Evidence $_.Exception.Message -Recommendation 'Re-run from an elevated PowerShell session on the lab VM.'
    }
}

function Get-LabRouteCheck {
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name 'Get-NetRoute' -ErrorAction SilentlyContinue)) {
        return Get-LabCheckResult -Name 'Default route' -Status 'Error' -Evidence 'Get-NetRoute is not available on this host.' -Recommendation 'Run this check on Windows.'
    }
    try {
        $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop)
        $gateways = @($routes | ForEach-Object { [string]$_.NextHop } | Where-Object { $_ -and $_ -ne '0.0.0.0' })
        return Test-LabDefaultRoute -Gateway $gateways
    }
    catch {
        return Get-LabCheckResult -Name 'Default route' -Status 'Error' -Evidence $_.Exception.Message -Recommendation 'Re-run elevated on the lab VM.'
    }
}

function Get-LabSmbCheck {
    [CmdletBinding()]
    param()
    $feature = $null
    $protocol = $null
    $require = $null
    $enable = $null
    $smbError = $null
    if (Get-Command -Name 'Get-SmbServerConfiguration' -ErrorAction SilentlyContinue) {
        try {
            $smb = Get-SmbServerConfiguration -ErrorAction Stop
            $protocol = $smb.EnableSMB1Protocol
            $require = $smb.RequireSecuritySignature
            $enable = $smb.EnableSecuritySignature
        }
        catch {
            $smbError = $_.Exception.Message
        }
    }
    if (Get-Command -Name 'Get-WindowsOptionalFeature' -ErrorAction SilentlyContinue) {
        try {
            $optional = Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol' -ErrorAction Stop
            $feature = ($optional.State -eq 'Enabled')
        }
        catch {
            if (-not $smbError) { $smbError = $_.Exception.Message }
        }
    }
    $smb1 = Test-LabSmb1State -FeatureEnabled $feature -ServerProtocolEnabled $protocol
    $signing = Test-LabSmbSigning -RequireSecuritySignature $require -EnableSecuritySignature $enable
    if ($smbError -and $smb1.Status -eq 'Error') {
        $smb1 = Get-LabCheckResult -Name 'SMBv1' -Status 'Error' -Evidence $smbError -Recommendation 'Re-run elevated on Windows.'
    }
    return @($smb1, $signing)
}

function Get-LabGuestCheck {
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name 'Get-LocalUser' -ErrorAction SilentlyContinue)) {
        return Get-LabCheckResult -Name 'Guest account' -Status 'Error' -Evidence 'Get-LocalUser is not available on this host.' -Recommendation 'Run this check on Windows.'
    }
    try {
        $guest = Get-LocalUser -Name 'Guest' -ErrorAction Stop
        return Test-LabGuestAccount -Enabled $guest.Enabled
    }
    catch {
        return Get-LabCheckResult -Name 'Guest account' -Status 'Error' -Evidence $_.Exception.Message -Recommendation 'Re-run elevated. A non-English install may name this account differently.'
    }
}

function Get-LabRegistryPolicyResult {
    [CmdletBinding()]
    param()
    $lsa = Get-LabRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ValueName 'LmCompatibilityLevel'
    $wdigest = Get-LabRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -ValueName 'UseLogonCredential'
    $autorun = Get-LabRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ValueName 'NoDriveTypeAutoRun'
    $scriptBlock = Get-LabRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ValueName 'EnableScriptBlockLogging'
    $moduleLog = Get-LabRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' -ValueName 'EnableModuleLogging'
    $llmnr = Get-LabRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ValueName 'EnableMulticast'
    $denyRdp = Get-LabRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ValueName 'fDenyTSConnections'
    $nla = Get-LabRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ValueName 'UserAuthentication'
    return @(
        (Test-LabNtlmCompatibility -Level $lsa.Value -ValuePresent $lsa.Found),
        (Test-LabWdigest -RegistryValue $wdigest.Value -ValuePresent $wdigest.Found),
        (Test-LabAutoRun -NoDriveTypeAutoRun $autorun.Value -ValuePresent $autorun.Found),
        (Test-LabScriptBlockLogging -Enabled $scriptBlock.Value -ValuePresent $scriptBlock.Found),
        (Test-LabModuleLogging -Enabled $moduleLog.Value -ValuePresent $moduleLog.Found),
        (Test-LabLlmnr -EnableMulticast $llmnr.Value -ValuePresent $llmnr.Found),
        (Test-LabRdpState -RemoteDesktopDenied $denyRdp.Value -NetworkLevelAuthentication $nla.Value)
    )
}

function Get-LabDefenderCheck {
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue)) {
        return Test-LabDefenderRealtime -Enabled $null
    }
    try {
        $status = Get-MpComputerStatus -ErrorAction Stop
        return Test-LabDefenderRealtime -Enabled $status.RealTimeProtectionEnabled
    }
    catch {
        return Get-LabCheckResult -Name 'Microsoft Defender real-time protection' -Status 'Error' -Evidence $_.Exception.Message -Recommendation 'Re-run elevated on Windows.'
    }
}

function Get-LabLocalAdministratorCheck {
    [CmdletBinding()]
    param([string[]]$StandardAccount)
    if (-not (Get-Command -Name 'Get-LocalGroupMember' -ErrorAction SilentlyContinue)) {
        return Test-LabLocalAdministratorMembership -Members @() -StandardAccount $StandardAccount -Collected $false
    }
    try {
        $members = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | ForEach-Object { [string]$_.Name })
        return Test-LabLocalAdministratorMembership -Members $members -StandardAccount $StandardAccount -Collected $true
    }
    catch {
        return Get-LabCheckResult -Name 'Local administrators' -Status 'Error' -Evidence $_.Exception.Message -Recommendation 'Re-run elevated. The group may not be named Administrators on a non-English system.'
    }
}

function Get-LabAuditCheck {
    [CmdletBinding()]
    param()
    $auditpol = Get-Command -Name 'auditpol.exe' -ErrorAction SilentlyContinue
    if (-not $auditpol) {
        return Get-LabCheckResult -Name 'Audit policy' -Status 'Error' -Evidence 'auditpol.exe is not available on this host.' -Recommendation 'Run this check on Windows.'
    }
    try {
        $output = & $auditpol.Source /get /category:* 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            return Get-LabCheckResult -Name 'Audit policy' -Status 'Error' -Evidence $output.Trim() -Recommendation 'Run auditpol from an elevated session.'
        }
        $parsed = ConvertFrom-LabAuditPol -Text $output
        return Test-LabAuditPolicy -Settings $parsed
    }
    catch {
        return Get-LabCheckResult -Name 'Audit policy' -Status 'Error' -Evidence $_.Exception.Message -Recommendation 'Run auditpol from an elevated session.'
    }
}

function Get-LabPasswordCheck {
    [CmdletBinding()]
    param()
    $net = Get-Command -Name 'net.exe' -ErrorAction SilentlyContinue
    if (-not $net) {
        return Test-LabPasswordPolicy -MinimumLength $null -LockoutThreshold $null
    }
    try {
        $output = & $net.Source accounts 2>&1 | Out-String
        $parsed = ConvertFrom-LabNetAccountPolicy -Text $output
        return Test-LabPasswordPolicy -MinimumLength $parsed.MinimumLength -LockoutThreshold $parsed.LockoutThreshold
    }
    catch {
        return Get-LabCheckResult -Name 'Password and lockout policy' -Status 'Error' -Evidence $_.Exception.Message -Recommendation 'Read the domain password policy with the Active Directory module when this VM is the domain controller.'
    }
}

function Get-LabUpdateCheck {
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name 'Get-Service' -ErrorAction SilentlyContinue)) {
        return Test-LabUpdateService -ServiceStatus ''
    }
    try {
        $service = Get-Service -Name 'wuauserv' -ErrorAction Stop
        return Test-LabUpdateService -ServiceStatus ([string]$service.Status)
    }
    catch {
        return Test-LabUpdateService -ServiceStatus ''
    }
}

function Get-LabHardeningReport {
    <#
    .SYNOPSIS
        Build the read-only lab hardening report.
    .PARAMETER StandardAccount
        Account names that should not be local administrators.
    #>
    [CmdletBinding()]
    param(
        [string[]]$StandardAccount = @('alice', 'bob', 'carol')
    )
    $checks = @()
    $checks += Get-LabFirewallCheck
    $checks += Get-LabRouteCheck
    $checks += Get-LabSmbCheck
    $checks += Get-LabGuestCheck
    $checks += Get-LabRegistryPolicyResult
    $checks += Get-LabDefenderCheck
    $checks += Get-LabLocalAdministratorCheck -StandardAccount $StandardAccount
    $checks += Get-LabAuditCheck
    $checks += Get-LabPasswordCheck
    $checks += Get-LabUpdateCheck
    [pscustomobject]@{
        ComputerName   = $env:COMPUTERNAME
        CollectedAtUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        Notice         = 'Read-only lab check. A Pass is not an authorization to attack, and it is not a CIS certification.'
        Checks         = @($checks)
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $report = Get-LabHardeningReport -StandardAccount $StandardAccount
    if ($OutputPath) {
        $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutputPath -Encoding utf8
    }
    if ($PassThru -or -not $OutputPath) {
        Write-Output $report
    }
}
