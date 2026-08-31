#!/usr/bin/env bash
# Read the Security event log on the north DC - shows we can read every
# audit event (logon, Kerberos, account changes) on the DC.

evil-winrm -i winterfell.north.sevenkingdoms.local \
  -u Administrator -H dbd13e1c4e338284ac4e9874f7de6ef4 <<'PS_EOF'
Write-Host "[*] === Recent Kerberos TGT requests (Event 4768) ==="
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4768} -MaxEvents 5 |
  Select TimeCreated, @{N='User';E={($_.Properties[0].Value)}}, @{N='IP';E={($_.Properties[9].Value)}} |
  Format-Table -AutoSize
Write-Host ""
Write-Host "[*] === Recent Kerberos TGS requests (Event 4769) ==="
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4769} -MaxEvents 5 |
  Select TimeCreated, @{N='User';E={($_.Properties[0].Value)}}, @{N='Service';E={($_.Properties[2].Value)}}, @{N='IP';E={($_.Properties[6].Value)}} |
  Format-Table -AutoSize
Write-Host ""
Write-Host "[*] === Recent successful logons (Event 4624) ==="
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4624} -MaxEvents 5 |
  Select TimeCreated, @{N='User';E={($_.Properties[5].Value)}}, @{N='LogonType';E={($_.Properties[8].Value)}}, @{N='SourceIP';E={($_.Properties[18].Value)}} |
  Format-Table -AutoSize
Write-Host ""
Write-Host "[*] === Recent failed logons (Event 4625) ==="
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4625} -MaxEvents 5 -ErrorAction SilentlyContinue |
  Select TimeCreated, @{N='User';E={($_.Properties[5].Value)}}, @{N='LogonType';E={($_.Properties[10].Value)}}, @{N='SourceIP';E={($_.Properties[19].Value)}} |
  Format-Table -AutoSize
exit
PS_EOF
