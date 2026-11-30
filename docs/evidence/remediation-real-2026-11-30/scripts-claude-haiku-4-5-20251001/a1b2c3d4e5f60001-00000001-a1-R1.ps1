<#
NIMBREK SOC - remediation PROPOSAL for human review. The pipeline never runs it.
Case:          a1b2c3d4e5f60001-00000001
Playbook:      R1 - Reset the account's password and require a change at next logon
Alert:         rule 100212, event 4769, manager timestamp 2026-11-11T19:28:28.602+0000 (manager clock, may be skewed)
Generated:     2026-11-30T19:55:59.304040+00:00 | catalogue v1 | template R1 v1 | model claude-haiku-4-5-20251001 | attempt 1
Approval at the gate authorised generating this proposal only. Review every line.
Without -Apply every change runs as a preview (-WhatIf). Run on a domain controller,
as a domain admin, with the ActiveDirectory module.
#>
[CmdletBinding()]
param([switch]$Apply,
      [Parameter(Mandatory)][string]$ConfirmSid)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$d = Get-ADDomain
if ($d.DNSRoot -ne 'lab.local' -or $d.DomainSID.Value -ne 'S-1-5-21-153885558-3855985122-1781076326') {
    throw "Wrong domain: $($d.DNSRoot) $($d.DomainSID.Value)"
}
function Assert-NotProtected($acct) {
    $rid = $acct.SID.Value.Split('-')[-1]
    if ($rid -in @('500','502') -or $acct.SamAccountName -like '*$' -or $acct.SamAccountName -like 'svc_*' -or
        $acct.SamAccountName -in @('svc_sql_backup','adm_backup_legacy') -or
        $acct.ObjectGUID.Guid -eq 'dd002ba1-3992-4539-bf9b-9ee77df0952d') {
        throw "Protected account $($acct.SamAccountName): not handled by this playbook"
    }
}
$upn = 'crojas@LAB.LOCAL'
$u = @(Get-ADUser -Filter "UserPrincipalName -eq '$upn'" -Properties Enabled, PasswordLastSet)
if ($u.Count -ne 1) { throw "Expected exactly one account with UPN $upn, found $($u.Count)" }
$u = $u[0]
"Account: $($u.SamAccountName)  SID: $($u.SID.Value)  Enabled: $($u.Enabled)  PasswordLastSet: $($u.PasswordLastSet)"
if ($u.SID.Value -ne $ConfirmSid) { throw "SID $($u.SID.Value) is not the -ConfirmSid given: verify the account first" }
Assert-NotProtected $u
if ($Apply) {
    $pw = Read-Host -AsSecureString "New password for $($u.SamAccountName)"
} else {
    $pw = New-Object System.Security.SecureString   # preview only; no password is stored anywhere
}
Set-ADAccountPassword -Identity $u.SID -Reset -NewPassword $pw -WhatIf:(-not $Apply)
Set-ADUser -Identity $u.SID -ChangePasswordAtLogon $true -WhatIf:(-not $Apply)
