BeforeAll {
    $scriptPath = Join-Path $PSScriptRoot '..\Get-LabHardeningReport.ps1'
    . $scriptPath
}

Describe 'Firewall evaluation' {
    It 'fails when a profile is off' {
        $result = Test-LabFirewallState -Profiles @(
            [pscustomobject]@{ Name = 'Domain'; Enabled = $true },
            [pscustomobject]@{ Name = 'Private'; Enabled = $false },
            [pscustomobject]@{ Name = 'Public'; Enabled = $true }
        )
        $result.Status | Should -Be 'Fail'
    }

    It 'passes when Domain, Private, and Public are on' {
        $result = Test-LabFirewallState -Profiles @(
            [pscustomobject]@{ Name = 'Domain'; Enabled = $true },
            [pscustomobject]@{ Name = 'Private'; Enabled = $true },
            [pscustomobject]@{ Name = 'Public'; Enabled = $true }
        )
        $result.Status | Should -Be 'Pass'
    }
}

Describe 'Isolation and identity checks' {
    It 'passes when no default gateway is set' {
        (Test-LabDefaultRoute -Gateway @()).Status | Should -Be 'Pass'
    }

    It 'asks for review when a gateway is present' {
        (Test-LabDefaultRoute -Gateway @('10.10.10.254')).Status | Should -Be 'Review'
    }

    It 'fails when SMBv1 is on' {
        (Test-LabSmb1State -FeatureEnabled $true -ServerProtocolEnabled $false).Status | Should -Be 'Fail'
    }

    It 'passes when SMBv1 is off' {
        (Test-LabSmb1State -FeatureEnabled $false -ServerProtocolEnabled $false).Status | Should -Be 'Pass'
    }

    It 'fails a weak NTLM level' {
        (Test-LabNtlmCompatibility -Level 1 -ValuePresent $true).Status | Should -Be 'Fail'
    }

    It 'passes NTLM level 5' {
        (Test-LabNtlmCompatibility -Level 5 -ValuePresent $true).Status | Should -Be 'Pass'
    }

    It 'fails when WDigest stores credentials' {
        (Test-LabWdigest -RegistryValue 1 -ValuePresent $true).Status | Should -Be 'Fail'
    }

    It 'fails when script block logging is missing' {
        (Test-LabScriptBlockLogging -Enabled $null -ValuePresent $false).Status | Should -Be 'Fail'
    }

    It 'fails LLMNR when the policy is missing' {
        (Test-LabLlmnr -EnableMulticast $null -ValuePresent $false).Status | Should -Be 'Fail'
    }
}

Describe 'Local administrators' {
    It 'fails when a day-to-day lab account is a member' {
        $result = Test-LabLocalAdministratorMembership -Members @('LAB\alice', 'LAB\Administrator') -StandardAccount @('alice')
        $result.Status | Should -Be 'Fail'
    }

    It 'asks for review when Domain Admins remains a member' {
        $result = Test-LabLocalAdministratorMembership -Members @('LAB\Administrator', 'LAB\Domain Admins')
        $result.Status | Should -Be 'Review'
    }

    It 'passes when only Administrator remains' {
        $result = Test-LabLocalAdministratorMembership -Members @('LAB\Administrator')
        $result.Status | Should -Be 'Pass'
    }
}

Describe 'Audit and password parsers' {
    It 'parses English auditpol lines' {
        $text = @"
Security Group Management
  Logon                                                Success and Failure
  Account Lockout                                      Success and Failure
  User Account Management                              Success and Failure
  Security Group Management                            Success and Failure
  Process Creation                                     Success and Failure
  Kerberos Authentication Service                      Success and Failure
  Kerberos Service Ticket Operations                   Success and Failure
"@
        $parsed = ConvertFrom-LabAuditPol -Text $text
        (Test-LabAuditPolicy -Settings $parsed).Status | Should -Be 'Pass'
    }

    It 'fails when logon auditing is off' {
        $parsed = ConvertFrom-LabAuditPol -Text "  Logon                                                No Auditing`n  Account Lockout                                      Success and Failure"
        # The other required names are missing, and Logon is No Auditing, so the result is Fail.
        (Test-LabAuditPolicy -Settings $parsed).Status | Should -Be 'Fail'
    }

    It 'parses net accounts' {
        $text = @"
Minimum password length: 14
Lockout threshold: 5
"@
        $parsed = ConvertFrom-LabNetAccountPolicy -Text $text
        $parsed.MinimumLength | Should -Be 14
        $parsed.LockoutThreshold | Should -Be 5
        (Test-LabPasswordPolicy -MinimumLength $parsed.MinimumLength -LockoutThreshold $parsed.LockoutThreshold).Status | Should -Be 'Pass'
    }

    It 'fails a never-lockout policy' {
        (Test-LabPasswordPolicy -MinimumLength 14 -LockoutThreshold 0).Status | Should -Be 'Fail'
    }
}

Describe 'Script shape' {
    It 'parses without syntax errors' {
        $tokens = $null
        $errors = $null
        $path = Join-Path $PSScriptRoot '..\Get-LabHardeningReport.ps1'
        [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0
    }

    It 'defines the report command' {
        Get-Command -Name 'Get-LabHardeningReport' | Should -Not -BeNullOrEmpty
    }
}
