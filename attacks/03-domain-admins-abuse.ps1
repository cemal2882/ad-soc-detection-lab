# Attack 3 - Domain Admins abuse (MITRE T1484 / T1098)
# Lab use only. Adds a normal account to Domain Admins to simulate privilege
# escalation / persistence. Generates 4728 on the DC -> Wazuh rule 60159.

Add-ADGroupMember -Identity "Domain Admins" -Members "cemal"
Get-ADGroupMember "Domain Admins" | Select-Object Name

# --- cleanup (always remove the unauthorised member afterwards) ---
Remove-ADGroupMember -Identity "Domain Admins" -Members "cemal" -Confirm:$false
