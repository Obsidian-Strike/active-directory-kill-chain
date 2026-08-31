# Phase 4.3 — Privilege Escalation

**Date completed:** 2026-06-27.
**Status:** ✅ Complete — 9 evidence records, gap-free numbering.
**Total size:** 896 MB (videos 892 MB · images 3.4 MB · logs 120 KB · bloodhound graphs 864 KB · loot 28 KB).

## New credential & vulnerability outcomes

| Source | Result |
|---|---|
| **Kerberoast (4.3.02 north via brandon)** | 3 AES TGS hashes — `sansa.stark`, `jon.snow`, `sql_svc` |
| **Kerberoast (4.3.03 essos via missandei)** | 1 RC4 TGS hash — `sql_svc` |
| **hashcat -m 19700 (4.3.04)** | 🎯 cracked `jon.snow` → `iknownothing` |
| **john krb5tgs (4.3.05)** | essos `sql_svc` not in rockyou (deferred to custom wordlist later) |
| **BloodHound (4.3.06–07)** | Two graphs collected (north + essos) for offline analysis |
| **certipy-ad find (4.3.08)** | **ESC8** (Web Enrollment over HTTP on KINGSLANDING) + **ESC1**-style template misconfigs found |
| **nxc validation (4.3.09)** | `jon.snow:iknownothing` authenticates on all 5 hosts via SMB, no WinRM rights |

Cumulative cracked credentials now total **3** (brandon.stark, missandei, jon.snow). All stored in `4.2_initial-access/_loot/credentials.txt`.

## Cumulative findings (continues F-17 …)

| FID | Finding | Where | Severity |
|---|---|---|---|
| F-17 | Service accounts with SPN registered → Kerberoastable | sansa.stark, jon.snow, **sql_svc** (north + essos) | Critical (offline-crackable when cleartext password is weak) |
| F-18 | Weak password on a service account | `jon.snow` → `iknownothing` (GoT-themed) | Critical (cracked in <30 s on CPU) |
| F-19 | AES-only Kerberos on most service accounts forces TGT-mediated roasting | north sansa/jon/sql_svc | Low (more secure than RC4 but cracking still possible with weak pass) |
| F-20 | AD CS **ESC8** — Web Enrollment over HTTP, no HTTPS/EPA enforcement | KINGSLANDING (192.168.56.10) | **Critical** (NTLM relay → certificate → Pass-the-Cert → DA in the forest) |
| F-21 | AD CS templates with overly broad enrollment rights | sevenkingdoms-CA `User`, `Workstation`, others (see `_certipy/find_output.txt` after full export) | High (basis for ESC1, ESC2, ESC4 escalations) |
| F-22 | Foothold credential set works **across forest trust** (essos ↔ sevenkingdoms) | brandon.stark + missandei + jon.snow all auth on the other forest's DC | Medium (cross-forest blast radius — pivoting easier) |

## Evidence index (gap-free)

| ID | Tool | Command (abbreviated) | Result | Status |
|---|---|---|---|---|
| 4.3.01 | impacket-GetUserSPNs | `-target-domain sevenkingdoms.local north.sevenkingdoms.local/brandon.stark:iseedeadpeople` | No SPNs in parent forest | ✅ |
| 4.3.02 | impacket-getTGT + GetUserSPNs (`-k`) | TGT-first → AES-friendly TGS request → north.sevenkingdoms.local | **3 AES TGS hashes** (sansa.stark, jon.snow, sql_svc) → `_loot/tgs_north.txt` | ✅ |
| 4.3.03 | impacket-getTGT + GetUserSPNs (`-k`) | Same flow, essos.local via missandei TGT | **1 RC4 TGS hash** (sql_svc) → `_loot/tgs_essos.txt` | ✅ |
| 4.3.04 | hashcat -m 19700 | AES256 TGS crack vs rockyou_100k (suspended GOAD VMs to free RAM) | **jon.snow → iknownothing** (1/3 cracked) | ✅ |
| 4.3.05 | john --format=krb5tgs | RC4 TGS crack vs rockyou (essos sql_svc) | 0 cracked — password not in rockyou | ✅ |
| 4.3.06 | bloodhound-python | `-u brandon.stark -d north.sevenkingdoms.local -c All --zip` | 3 zip files (~525 KB) — collection successful | ✅ |
| 4.3.07 | bloodhound-python | `-u missandei -d essos.local -c All --zip` | 2 zip files (~340 KB) — collection successful | ✅ |
| 4.3.08 | certipy-ad find | `-u brandon.stark@north.sevenkingdoms.local -dc-ip 192.168.56.10 -stdout` | **ESC8 found** + many ESC1-candidate templates listed | ✅ |
| 4.3.09 | nxc smb + nxc winrm | `-u jon.snow -p iknownothing -d north.sevenkingdoms.local` | SMB auth on all 5 hosts; no WinRM rights | ✅ |

## Detection / Defense notes

| Technique | Detection | Mitigation |
|---|---|---|
| Kerberoast (AES) | Event **4769** with high frequency to a single account; ETYPE = 18 in the ticket request | Disable SPN on user accounts (use gMSA); strong service-account passwords ≥ 28 chars; alert on bursty 4769 |
| TGS offline crack | None on the network | Long random passwords on accounts with SPN; AES-only doesn't help if the password is still weak |
| BloodHound collection | Burst of LDAP queries (port 389) and SMB session enumeration; event 5145 share access | Disable anonymous LDAP; require LDAP signing + channel binding; audit unusual ldapSearch volume |
| certipy-ad find | LDAP enumeration of `CN=Public Key Services,CN=Services,CN=Configuration,…` | Restrict who can read AD CS templates; remove unused templates; require manager approval on issuance |
| ESC8 (Web Enrollment HTTP) | HTTP/HTTPS access logs on AD CS server's IIS | **Disable HTTP enrollment; require HTTPS + Extended Protection for Authentication (EPA)** ; remove enrollment rights from generic groups |

## Re-records performed (per the "rewrite from scratch on error" rule)

- **4.3.01** — initial attempt authenticated as `sevenkingdoms.local/brandon.stark` (wrong realm; brandon is in `north.*`). Re-recorded with the correct cross-domain query.
- **4.3.02** — three rounds of re-recording:
  1. KDC refused RC4 TGS (`KDC_ERR_ETYPE_NOSUPP`) because the SPN accounts only have AES keys. Fixed by chaining `impacket-getTGT` first then `GetUserSPNs -k -no-pass` so the request comes from a Kerberos-authenticated session and ETYPE is negotiated to AES.
  2. The `&&` in the chained command was interpreted by konsole's outer bash before reaching the typewriter. Switched the CMD passthrough to a temp file (`/tmp/goad_rec_cmd`) so all metacharacters survive intact.
  3. Font auto-shrink was over-aggressive (10pt for tabular output). Adjusted formula: default 18pt, only shrink when actual output (excluding metadata header + opaque blobs > 260 cols) exceeds the 18pt fit. Floor 9pt for genuinely wide tables.
- **4.3.04** — hashcat OOM'd because PoCL CPU device is capped at 2 GB allocatable and GOAD VMs were eating RAM. Workflow: `VBoxManage controlvm GOAD-* savestate` → run hashcat → `VBoxManage startvm`. Old broken take overwritten.
- **4.3.08** — first take had `-target-domain sevenkingdoms.local` which certipy-ad v5 does not accept. Removed the bad flag; re-recorded.

## Pipeline improvements landed in this phase

- **CMD passthrough via `/tmp/goad_rec_cmd`** — typewriter reads the full command from a file instead of argv, so any `&&`, quoting, env-var prefixes survive shell tokenization on the konsole launch line.
- **Adaptive font sizing** — default 18pt; shrinks (down to 9pt floor) only when real tabular output exceeds the 18pt-fits-on-screen threshold. Metadata header lines and single opaque blobs > 260 cols are excluded from the calc.
- **Both screenshots extracted from the video itself** — no more spectacle race with KDE focus drift. IMG_A = `duration − 3 s` (mid-hold), IMG_B = `duration − 0.3 s` (final konsole frame).
- **Trailing-0.5s trim on every video** — removes the post-gsr-stop window where the test konsole tears down and could briefly expose what's behind it (e.g., the operator's working konsole).

## Loot

```
_loot/
├── tgs_north.txt        (3 AES TGS hashes)
├── tgs_essos.txt        (1 RC4 TGS hash)
└── tgs_all.txt          (combined)

_bloodhound/             (5 zip files = 2 forest graphs + intermediate dumps)
_certipy/                (output dir, certipy-ad printed to stdout this run; -text/-output prefix can be re-run for files)
```

Cumulative cracked plaintexts in `../4.2_initial-access/_loot/credentials.txt`.

## Deferred to 4.4 / 4.5

- **ESC8 exploitation** — Coerce DC auth to KINGSLANDING via PetitPotam / PrinterBug, relay to AD CS web-enrollment (HTTP), obtain a DC certificate, Pass-the-Cert → Domain Admin. Will be the centerpiece of 4.5 (Domain Dominance).
- **Kerberoast sql_svc cracking** — custom wordlist with GOAD/SQL-themed passwords; if cracked, gives SQL Server admin on CASTELBLACK and BRAAVOS.
- **BloodHound graph analysis** — load the .zip into a BloodHound UI (separate machine — KDE+VMs RAM-bound) to query "Shortest Paths to Domain Admins" and validate the planned ESC8 chain.
- **jon.snow constrained delegation abuse** — jon.snow has CIFS/HTTP SPNs to thewall.north.sevenkingdoms.local with `constrained` delegation. Can request impersonation tickets for any user to those SPNs → potential to act as DA on thewall.
- **WinRM-eligible accounts** — currently brandon and jon.snow can't WinRM. Need to find an account in `Remote Management Users` (BloodHound graph + member-of queries).

## Phase artifacts

```
4.3_privilege-escalation/
├── MANIFEST.md
├── _loot/        TGS hashes
├── _bloodhound/  BloodHound .zip exports (north + essos forests)
├── _certipy/     AD CS enumeration output (empty in this take; `-output prefix` would file it)
├── _wordlists/   (kept for parity; reused users_north etc. from 4.2)
├── videos/   VID_4.3_{01..09}_<slug>.mp4   (HEVC 1080p30 CBR 40 Mbps, dynamic-font, trimmed −0.5s)
├── images/   IMG_4.3_{01..09}_<slug>{a,b}.png   (a = mid-hold extract, b = final-frame extract)
└── logs/     LOG_4.3_{01..09}_<slug>.txt
```
