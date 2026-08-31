# Phase 4.1 — Reconnaissance & Enumeration

**Lab:** `3c1bac-goad-virtualbox` on `192.168.56.0/24` (host-only).
**Date completed:** 2026-06-27.
**Status:** ✅ Complete — 16 evidence records, gap-free numbering, no broken takes.
**Total size:** 2.5 GB (videos ~2.5 GB · images 8.4 MB · logs 76 KB · wordlists 8 KB).

## Discovered topology

GOAD reveals a **two-forest with a child-domain** layout:

```
sevenkingdoms.local  (forest root)
├── KINGSLANDING   192.168.56.10   Server 2019  DC + GC + DNS + IIS
└── north.sevenkingdoms.local  (child)
    ├── WINTERFELL  192.168.56.11   Server 2019  DC + GC + DNS
    └── CASTELBLACK 192.168.56.22   Server 2019  member + MSSQL 2019

essos.local          (separate forest)
├── MEEREEN        192.168.56.12   Server 2016  DC + GC + DNS
└── BRAAVOS        192.168.56.23   Server 2016  member + MSSQL 2019
```

192.168.56.100 is alive (ARP only) but has no open ports in the top 1000; treated as a stale lease, not an attack surface.

## Cumulative findings table (feeds the thesis)

| FID | Finding | Where | Severity |
|---|---|---|---|
| F-01 | SMBv1 enabled | MEEREEN, BRAAVOS | High (legacy vulns: MS17-010 et al) |
| F-02 | SMB signing disabled | CASTELBLACK, BRAAVOS | High (NTLM relay → SMB exec) |
| F-03 | SMB null-session authentication accepted | All 3 DCs (KINGSLANDING, WINTERFELL, MEEREEN) | Medium (information disclosure surface) |
| F-04 | Anonymous LDAP rootDSE disclosure | KINGSLANDING (and likely others) | Low (informational — but reveals naming contexts, GC presence, supported SASL) |
| F-05 | Domain SID disclosable via SMB RPC (lsaquery) | KINGSLANDING (sevenkingdoms.local) | Low → enables RID-based crafting later |
| F-06 | Domain enumeration via Kerberos AS-REQ pre-auth probe | All 3 KDCs | Medium (no creds needed to confirm valid usernames; basis for password spray + AS-REP roast in 4.2) |
| F-07 | Service account `sql_svc` present in both child domains | north.sevenkingdoms.local, essos.local | High (likely Kerberoastable; pivots to MSSQL on SRV02/SRV03 — see 4.3) |
| F-08 | RDP exposed (3389) on every host | All 5 | Medium (lateral-movement opportunity if creds obtained) |
| F-09 | WinRM exposed (5985/5986) on every host | All 5 | Medium (cleanest evil-winrm shell vector once creds are obtained) |
| F-10 | MSSQL 2019 reachable | CASTELBLACK, BRAAVOS | High (xp_cmdshell + linked-server abuse potential — 4.3/4.4) |

## Identified valid usernames (kerbrute, 22 unique accounts)

| Domain | Users (22 total) |
|---|---|
| sevenkingdoms.local | `Administrator`, `joffrey.baratheon`, `robert.baratheon`, `jaime.lannister`, `cersei.lannister`, `tywin.lannister`, `stannis.baratheon` |
| north.sevenkingdoms.local | `Administrator`, `eddard.stark`, `catelyn.stark`, `robb.stark`, `sansa.stark`, `arya.stark`, `brandon.stark`, `jon.snow`, `samwell.tarly`, `hodor`, **`sql_svc`** |
| essos.local | `Administrator`, `daenerys.targaryen`, `viserys.targaryen`, `jorah.mormont`, `khal.drogo`, `missandei`, **`sql_svc`** |

## Evidence index (gap-free)

| ID | Tool | Command | Result summary | Evidence | Status |
|---|---|---|---|---|---|
| 4.1.01 | nmap | `nmap -sn 192.168.56.0/24` | 7 hosts up (5 GOAD VMs + Kali + stale 192.168.56.100) | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.02 | nmap | `nmap -sV -O --top-ports=1000 -Pn 192.168.56.10` | KINGSLANDING = Server 2019 DC; all AD ports + IIS 10 | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.03 | nmap | `nmap -sV -O --top-ports=1000 -Pn 192.168.56.11` | WINTERFELL = Server 2019 DC; classic AD profile | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.04 | nmap | `nmap -sV -O --top-ports=1000 -Pn 192.168.56.12` | MEEREEN = Server 2016/2019 DC for essos.local | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.05 | nmap | `nmap -sV -O --top-ports=1000 -Pn 192.168.56.22` | CASTELBLACK = Server 2019 member + MSSQL 2019 | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.06 | nmap | `nmap -sV -O --top-ports=1000 -Pn 192.168.56.23` | BRAAVOS = Server 2016/2019 member + MSSQL 2019 | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.07 | nmap | `nmap -sV -O --top-ports=1000 -Pn 192.168.56.100` | Alive (ARP) but no open ports — stale lease | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.08 | NetExec | `nxc smb 192.168.56.0/24` | Per-host SMB banner: OS, NetBIOS name, domain, signing, SMBv1, null-auth flags (5 hosts profiled) | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.09 | NetExec | `nxc smb 192.168.56.0/24 -u '' -p '' --shares` | All 5 → STATUS_ACCESS_DENIED (shares not anonymously listable) | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.10 | NetExec | `nxc smb 192.168.56.10 -u '' -p '' --pass-pol` | Null session authenticates but SAMR/policy read denied (hardened default) | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.11 | NetExec | `nxc smb 192.168.56.10 -u '' -p '' --rid-brute 2000` | LSAD anonymous denied (`STATUS_ACCESS_DENIED`) — no RID-brute via null | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.12 | enum4linux-ng | `enum4linux-ng -A 192.168.56.10` | Disclosed NetBIOS name SEVENKINGDOMS, **Domain SID `S-1-5-21-723248881-2498680320-1357066216`**, DC role flags. User/share enumeration denied. | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.13 | ldapsearch | `ldapsearch -x -H ldap://192.168.56.10 -s base -b '' '(objectclass=*)'` | rootDSE leaks: `rootDomainNamingContext=DC=sevenkingdoms,DC=local`, `domainFunctionality=7` (Server 2016 FL), `isGlobalCatalogReady=TRUE`, supported SASL mechanisms | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.14 | kerbrute | `kerbrute userenum --dc 192.168.56.10 -d sevenkingdoms.local _wordlists/goad_users.txt` | **8 valid usernames** in sevenkingdoms.local | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.15 | kerbrute | `kerbrute userenum --dc 192.168.56.11 -d north.sevenkingdoms.local _wordlists/goad_users.txt` | **12 valid usernames** in north.sevenkingdoms.local — includes `sql_svc` | VID/IMGa/IMGb/LOG | ✅ |
| 4.1.16 | kerbrute | `kerbrute userenum --dc 192.168.56.12 -d essos.local _wordlists/goad_users.txt` | **8 valid usernames** in essos.local — includes `sql_svc` | VID/IMGa/IMGb/LOG | ✅ |

## Detection / Defense notes summary

| Technique | Detection signal | Mitigation |
|---|---|---|
| nmap ICMP/ARP sweep | Burst of ARP req on L2; IDS rule on Zeek `arp.log`. Host-based unaware | Network segmentation; ARP monitoring on critical VLANs; honey-hosts |
| nmap full -sV scan | Many SYN/connect attempts; Windows Defender Firewall event logs (5152, 5157); IDS service-fingerprint signatures | EDR with port-scan heuristic; Windows Firewall logging enabled |
| NetExec null SMB session | Event 4624 (logon type 3) with empty username on DC | Set `RestrictAnonymousSAM=1` (already enforced here for SAMR); audit 4624 anon |
| enum4linux-ng | Same as SMB null + many SMB session opens/closes | Same as above; DCs should be in a high-audit GPO |
| Anonymous LDAP rootDSE | Bind 4624 + LDAP `ConnectAsAnonymous` log if Diagnostics LDAP=2 | Block port 389 from non-trusted networks; enable LDAP signing + channel binding |
| kerbrute userenum (AS-REQ no pre-auth) | Event 4768 (TGT request) with `Result Code = 0x6` for unknown users; 0x18 for known users — burst-pattern detectable | SIEM rule on `4768 result=0x6/0x18` burst per source IP; Account Lockout policy with `bad password threshold` for repeated AS-REQ |

## Things deferred to later phases

- **AS-REP roasting** (`impacket-GetNPUsers -no-pass`): requires only usernames (have them now), but the resulting hashes belong in 4.2 (initial-access creds).
- **Kerberoasting** of `sql_svc`: requires an authenticated TGT, so 4.2/4.3 territory.
- **BloodHound / SharpHound** collection: requires at least one valid credential — first cred in 4.2 will let us run `bloodhound-python -c All ...` against all three domains.
- **MSSQL probing** (impersonation, linked servers, `EXEC AS LOGIN`): tied to the `sql_svc` Kerberoast path or anonymous MSSQL login attempts in 4.3.

## Re-records performed in this phase (per the "rewrite from scratch on error" rule)

- **4.1.01** — original recording took IMG_A too early (caught nmap mid-scan). Re-recorded after fixing `_record.sh` to take the spectacle on the DONE sentinel. Old broken files were overwritten.
- **4.1.12** — original command used `-d sevenkingdoms.local` (`-d` is a debug flag in enum4linux-ng, not domain). Fixed to plain `enum4linux-ng -A 192.168.56.10`. Old broken files were overwritten.

## Phase artifacts

```
4.1_recon-enumeration/
├── MANIFEST.md            (this file)
├── _wordlists/
│   └── goad_users.txt     (49 candidate names: GoT characters + admins + sql/svc helpers)
├── videos/   VID_4.1_{01..16}_<slug>.mp4   (HEVC 1080p30 CBR 40 Mbps)
├── images/   IMG_4.1_{01..16}_<slug>{a,b}.png   (a = lossless Spectacle; b = last video frame)
└── logs/     LOG_4.1_{01..16}_<slug>.txt
```
