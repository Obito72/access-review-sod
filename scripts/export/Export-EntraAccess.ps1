<#
.SYNOPSIS
    Export Entra ID users and their access for the Access Review & SoD Analyzer. Read-only.

.DESCRIPTION
    Writes two CSV files into -OutputPath:
      entra_users.csv        users with sign-in activity, manager and MFA registration
      entra_assignments.csv  direct group memberships, directory roles (active, permanent, PIM-eligible)
                             and app role assignments (direct and inherited through groups)

    Uses Microsoft Graph through the Microsoft.Graph.Authentication module (Invoke-MgGraphRequest),
    so no other Graph SDK modules are needed. Nothing in the tenant is changed.

    Graph permissions (all read-only; delegated or application):
      User.Read.All                    users, manager
      AuditLog.Read.All                signInActivity, userRegistrationDetails (MFA)
      GroupMember.Read.All             group memberships, group app role assignments
      RoleManagement.Read.Directory    directory role assignments and PIM eligibility schedules
      Application.Read.All             app role names on service principals
    signInActivity needs Entra ID P1; PIM eligibility needs P2 (skipped with a warning if absent).

.EXAMPLE
    # Interactive (delegated). Signed-in user needs e.g. Global Reader + Reports Reader.
    ./Export-EntraAccess.ps1 -OutputPath ./data/prod

.EXAMPLE
    # App-only with a certificate (scheduled runs)
    ./Export-EntraAccess.ps1 -OutputPath ./data/prod -TenantId <tenant> -ClientId <app id> -CertificateThumbprint <thumb>
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$TenantId,
    [string]$ClientId,
    [string]$CertificateThumbprint,
    [switch]$ExcludeGuests
)

$ErrorActionPreference = 'Stop'
Import-Module Microsoft.Graph.Authentication

$scopes = 'User.Read.All', 'AuditLog.Read.All', 'GroupMember.Read.All', 'RoleManagement.Read.Directory', 'Application.Read.All'
if ($ClientId -and $CertificateThumbprint) {
    Connect-MgGraph -TenantId $TenantId -ClientId $ClientId -CertificateThumbprint $CertificateThumbprint -NoWelcome
} else {
    Connect-MgGraph -Scopes $scopes -TenantId $TenantId -NoWelcome
}

function Get-GraphAll([string]$Uri) {
    # Follows @odata.nextLink; retries on 429/503 honouring Retry-After.
    $items = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $attempt = 0
        while ($true) {
            try { $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject; break }
            catch {
                $status = $_.Exception.Response.StatusCode.value__
                if (($status -in 429, 503) -and $attempt -lt 5) {
                    $wait = [int]($_.Exception.Response.Headers.RetryAfter.Delta.TotalSeconds)
                    if (-not $wait) { $wait = [math]::Pow(2, $attempt + 1) }
                    Start-Sleep -Seconds $wait; $attempt++
                } else { throw }
            }
        }
        if ($page.value) { $items.AddRange([object[]]$page.value) }
        $Uri = $page.'@odata.nextLink'
    }
    return $items
}

function Format-Utc($value) {
    # Graph dates can arrive as strings or [datetime]; always write ISO-8601 UTC, never a locale format.
    if (-not $value) { return '' }
    return ([datetime]$value).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

New-Item -ItemType Directory -Force -Path $OutputPath | Out-Null
$base = 'https://graph.microsoft.com/v1.0'

Write-Host 'Users and sign-in activity...'
$select = 'id,userPrincipalName,displayName,mail,employeeId,department,jobTitle,accountEnabled,userType,createdDateTime,signInActivity'
$users = Get-GraphAll "$base/users?`$select=$select&`$top=500"
if ($ExcludeGuests) { $users = $users | Where-Object userType -ne 'Guest' }

Write-Host 'Managers...'
$managers = @{}
foreach ($u in (Get-GraphAll "$base/users?`$select=id&`$expand=manager(`$select=userPrincipalName)&`$top=500")) {
    if ($u.manager) { $managers[$u.id] = $u.manager.userPrincipalName }
}

Write-Host 'MFA registration...'
$mfa = @{}
try {
    foreach ($r in (Get-GraphAll "$base/reports/authenticationMethods/userRegistrationDetails?`$select=id,isMfaRegistered&`$top=999")) {
        $mfa[$r.id] = $r.isMfaRegistered
    }
} catch { Write-Warning "MFA registration report unavailable ($($_.Exception.Message)); isMfaRegistered left blank" }

$users | ForEach-Object {
    [pscustomobject]@{
        id                               = $_.id
        userPrincipalName                = $_.userPrincipalName
        displayName                      = $_.displayName
        mail                             = $_.mail
        employeeId                       = $_.employeeId
        department                       = $_.department
        jobTitle                         = $_.jobTitle
        managerUpn                       = $managers[$_.id]
        accountEnabled                   = "$($_.accountEnabled)".ToLower()
        userType                         = $_.userType
        createdDateTime                  = Format-Utc $_.createdDateTime
        lastSignInDateTime               = Format-Utc $_.signInActivity.lastSignInDateTime
        lastNonInteractiveSignInDateTime = Format-Utc $_.signInActivity.lastNonInteractiveSignInDateTime
        isMfaRegistered                  = if ($mfa.ContainsKey($_.id)) { "$($mfa[$_.id])".ToLower() } else { '' }
    }
} | Export-Csv -Path (Join-Path $OutputPath 'entra_users.csv') -NoTypeInformation -Encoding utf8

$upnById = @{}; foreach ($u in $users) { $upnById[$u.id] = $u.userPrincipalName }
$rows = [System.Collections.Generic.List[object]]::new()
function Add-Row($upn, $type, $resId, $resName, $assignId, $via, $state) {
    $rows.Add([pscustomobject]@{ userPrincipalName = $upn; assignmentType = $type; resourceId = $resId; resourceName = $resName
                                 assignmentId = $assignId; assignedVia = $via; assignmentState = $state })
}

Write-Host 'Directory roles...'
$roleNames = @{}
foreach ($d in (Get-GraphAll "$base/roleManagement/directory/roleDefinitions?`$select=id,displayName")) { $roleNames[$d.id] = $d.displayName }
$timeBound = @{}
try {
    foreach ($s in (Get-GraphAll "$base/roleManagement/directory/roleAssignmentSchedules?`$select=principalId,roleDefinitionId,scheduleInfo")) {
        if ($s.scheduleInfo.expiration.type -ne 'noExpiration') { $timeBound["$($s.principalId)|$($s.roleDefinitionId)"] = $true }
    }
} catch { Write-Warning 'PIM assignment schedules unavailable (needs Entra ID P2): all active role assignments reported as permanent' }
foreach ($a in (Get-GraphAll "$base/roleManagement/directory/roleAssignments?`$select=id,principalId,roleDefinitionId,directoryScopeId")) {
    if (-not $upnById.ContainsKey($a.principalId)) { continue }   # service principals and groups
    $state = if ($timeBound["$($a.principalId)|$($a.roleDefinitionId)"]) { 'active' } else { 'permanent' }
    Add-Row $upnById[$a.principalId] 'directoryRole' $a.roleDefinitionId $roleNames[$a.roleDefinitionId] $a.id 'direct' $state
}
try {
    foreach ($e in (Get-GraphAll "$base/roleManagement/directory/roleEligibilitySchedules?`$select=id,principalId,roleDefinitionId")) {
        if ($upnById.ContainsKey($e.principalId)) {
            Add-Row $upnById[$e.principalId] 'directoryRole' $e.roleDefinitionId $roleNames[$e.roleDefinitionId] $e.id 'direct' 'eligible'
        }
    }
} catch { Write-Warning 'PIM eligibility schedules unavailable (needs Entra ID P2): eligible roles not exported' }

Write-Host "Groups and app roles for $($users.Count) users..."
$spCache = @{}
function Get-AppRoleName($resourceId, $resourceName, $appRoleId) {
    if (-not $spCache.ContainsKey($resourceId)) {
        $spCache[$resourceId] = Invoke-MgGraphRequest -Method GET -Uri "$base/servicePrincipals/$($resourceId)?`$select=appRoles" -OutputType PSObject
    }
    $role = $spCache[$resourceId].appRoles | Where-Object id -eq $appRoleId
    $value = if ($role) { if ($role.value) { $role.value } else { $role.displayName } } else { 'Default Access' }
    return "$resourceName/$value"
}
$groupApps = @{}
$i = 0
foreach ($u in $users) {
    $i++; if ($i % 100 -eq 0) { Write-Host "  $i / $($users.Count)" }
    foreach ($g in (Get-GraphAll "$base/users/$($u.id)/memberOf/microsoft.graph.group?`$select=id,displayName")) {
        Add-Row $u.userPrincipalName 'group' $g.id $g.displayName '' 'direct' 'active'
        if (-not $groupApps.ContainsKey($g.id)) {
            $groupApps[$g.id] = Get-GraphAll "$base/groups/$($g.id)/appRoleAssignments?`$select=id,resourceId,resourceDisplayName,appRoleId"
        }
        foreach ($ga in $groupApps[$g.id]) {
            Add-Row $u.userPrincipalName 'appRole' $ga.appRoleId (Get-AppRoleName $ga.resourceId $ga.resourceDisplayName $ga.appRoleId) $ga.id "group:$($g.displayName)" 'active'
        }
    }
    foreach ($ar in (Get-GraphAll "$base/users/$($u.id)/appRoleAssignments?`$select=id,resourceId,resourceDisplayName,appRoleId")) {
        Add-Row $u.userPrincipalName 'appRole' $ar.appRoleId (Get-AppRoleName $ar.resourceId $ar.resourceDisplayName $ar.appRoleId) $ar.id 'direct' 'active'
    }
}
$rows | Export-Csv -Path (Join-Path $OutputPath 'entra_assignments.csv') -NoTypeInformation -Encoding utf8

Write-Host "Exported $($users.Count) users and $($rows.Count) assignments to $OutputPath"
Disconnect-MgGraph | Out-Null
