<#
NIMBREK SOC - remediation PROPOSAL for human review. The pipeline never runs it.
Case:          a1b2c3d4e5f60001-00000004
Playbook:      R3 - Remove the added member from the privileged group
Alert:         rule 100220, event 4728, manager timestamp 2026-11-19T06:51:01.366+0000 (manager clock, may be skewed)
Generated:     2026-11-30T19:56:07.585409+00:00 | catalogue v1 | template R3 v1 | model claude-haiku-4-5-20251001 | attempt 1
Approval at the gate authorised generating this proposal only. Review every line.
Without -Apply every change runs as a preview (-WhatIf). Run on a domain controller,
as a domain admin, with the ActiveDirectory module.
#>
[CmdletBinding()]
param([switch]$Apply)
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
$groupSid = 'S-1-5-21-153885558-3855985122-1781076326-512'
$memberSid = 'S-1-5-21-153885558-3855985122-1781076326-1107'
$g = Get-ADGroup -Identity $groupSid
$m = Get-ADUser -Identity $memberSid
"Group: $($g.Name) ($($g.SID.Value))  Member: $($m.SamAccountName) ($($m.SID.Value))"
if ($g.SID.Value -ne $groupSid -or $m.SID.Value -ne $memberSid) { throw "Identity mismatch" }
Assert-NotProtected $m
$now = @(Get-ADGroupMember -Identity $g.SID | Where-Object { $_.SID.Value -eq $memberSid })
if ($now.Count -eq 0) { "Not a member of $($g.Name) now: nothing to do"; return }
Remove-ADGroupMember -Identity $g.SID -Members $m.SID -Confirm:$false -WhatIf:(-not $Apply)
