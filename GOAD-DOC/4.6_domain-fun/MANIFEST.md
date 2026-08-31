# Phase 4.6 — "Having Fun Inside the Domain" (mayfly Part 13)

**Date completed:** 2026-06-28.
**Status:** ✅ Complete — 6 evidence records, gap-free numbering, **strongest Windows-side proof of the entire engagement.**
**Total size:** 528 MB.

## Outcome — practical control demonstrated from the Windows side

Every recording below contains **Windows-side output** (command output executed on a GOAD Windows host, Windows-formatted, Windows-confirmed): file listings, registry-style timestamps, the AD database folder listing, Group Policy contents, a marker file we wrote and read back, and the actual contents of NTLM hashes and LSA secrets pulled out of CASTELBLACK.

| What | Result |
|---|---|
| **RDP PtH attempt** | Windows accepts our PtH NTLM auth, then blocks interactive logon with a Windows policy dialog: *"Account restrictions are preventing this user from signing in"* — **strong defensive finding (F-34)**, captured visually with the Windows blue login chrome. |
| **evil-winrm PS session as Administrator** | Full interactive PowerShell on WINTERFELL. Confirmed identity `north\administrator`, hostname `winterfell`, OS `Microsoft Windows Server 2019 Datacenter Evaluation`, group membership `Domain Admins = {Administrator, eddard.stark}`. |
| **Protected-paths Read+Write** | Listed `C:\Windows\NTDS\` showing `ntds.dit` (20 MB AD database). Wrote `C:\Users\Public\GOAD_PWN.txt` with our marker and timestamp. Read it back. **Conclusive RW proof on the DC**. |
| **SYSVOL mirror + script discovery** | Recursed 17 files from `\\winterfell\SYSVOL`. Found `script.ps1` (plaintext creds) and `secret.ps1` (encrypted secret + embedded key). |
| **SYSVOL secret extraction** | Plaintext `NORTH\jeor.mormont : _L0ngCl@w_` from `script.ps1`. Offline PowerShell decrypt of `secret.ps1` → `powerkingftw135`. Validated `jeor.mormont` on every host → **Pwn3d! on CASTELBLACK** (new local-admin path independent of jon.snow). |
| **CASTELBLACK secretsdump** | 🎯 **`sql_svc : YouWillNotKerboroast1ngMeeeeee`** in LSA secrets (the password we couldn't crack via Kerberoast in 4.3/4.4). Plus cached MSCACHEv2 hashes for `sql_svc` + `robb.stark`, DPAPI machine/user keys, and CASTELBLACK$ machine account keys. |
| **RDP success path** (4.6.07) | After 4.6.01 documented Windows blocking the Administrator PtH RDP, this take proved a *working* RDP path: `xfreerdp /u:jeor.mormont /p:_L0ngCl@w_` (plaintext from SYSVOL) → CASTELBLACK desktop visible with Windows session-limit dialog (2-admin-RDP slot ceiling hit) — confirms full RDP auth + session establishment. Matches the Mayfly Part 13 pattern (plaintext, not PtH). |

## ⚠ Important caption for `IMG_4.6_01_winterfell-rdp-desktop{a,b}.png`

These two images show the Windows blue login screen with the dialog **"Account restrictions are preventing this user from signing in"** — they are *not* a successful RDP session. **PtH NTLM auth was accepted at the protocol level** (no auth-rejection error), then a Windows policy on WINTERFELL refused the *interactive logon* for the built-in Administrator account. Treat these images as evidence of finding **F-34 (defensive control)**, not as "we got an RDP shell." A *successful* RDP session is recorded separately in **4.6.07** using `jeor.mormont` (plaintext password harvested from SYSVOL in 4.6.05, local admin on CASTELBLACK) — Mayfly part 13's RDP examples also use plaintext (`/p:`), not PtH, for the same reason.

## Cumulative findings (continues F-34 …)

| FID | Finding | Where | Severity |
|---|---|---|---|
| F-34 | RDP interactive logon blocked for Administrator by Windows policy *(at least for PtH NTLM)* — Windows error: *"Account restrictions are preventing this user from signing in"* | WINTERFELL (north DC) | Low/Good — this is the *defense* that blocked the RDP path. (Note: it didn't block WinRM, see F-37) |
| F-35 | Plaintext credentials stored in a SYSVOL logon script readable by every domain user | `\\winterfell\SYSVOL\…\scripts\script.ps1` → `NORTH\jeor.mormont:_L0ngCl@w_` | **Critical** — classic SYSVOL leak; trivially harvested with any domain cred |
| F-36 | PowerShell `SecureString` encrypted with a key stored in the *same file* | `\\winterfell\SYSVOL\…\scripts\secret.ps1` → decrypts to `powerkingftw135` | High — operator misuse of `ConvertFrom-SecureString -Key` (the whole point of DPAPI is to NOT store the key) |
| F-37 | DA via WinRM is unrestricted while RDP is restricted (asymmetric defence) | WINTERFELL | Medium — admin interactive control still possible, the RDP restriction does not stop a sophisticated attacker |
| F-38 | LSA secret on a member server contains plaintext service password (autologon / service config) | `CASTELBLACK` → `north.sevenkingdoms.local\sql_svc:YouWillNotKerboroast1ngMeeeeee` | **Critical** — defeats Kerberoasting brute resistance entirely; any local admin on the server gets the cleartext |
| F-39 | MSCACHEv2 logon cache contains recent domain-user hashes | `CASTELBLACK` → `sql_svc`, `robb.stark` | High — offline-crackable; reveals which sensitive accounts log into this server |
| F-40 | `north\Administrator` and `CASTELBLACK\Administrator` share the same NTLM hash | CASTELBLACK SAM vs DCSync from 4.5 | Medium/informational — built-in local Administrator is mirrored to domain Administrator at provisioning |
| F-41 | RDP succeeds with a harvested plaintext password for a non-built-in local-admin account, even though the F-34 policy blocks built-in Administrator PtH RDP | CASTELBLACK (jeor.mormont with `/p:_L0ngCl@w_`) | Medium — defeats F-34 by switching account + cred source (SYSVOL plaintext, not NTLM PtH); matches Mayfly Part 13 pattern (`/p:`, not `/pth:`). Mitigation: enforce `Restricted Admin Mode` and "Deny log on through RDS" for *every* admin-equivalent account, not just built-in Administrator. |

## Evidence index (gap-free)

| ID | Tool | Command (abbreviated) | Result | Status |
|---|---|---|---|---|
| 4.6.01 | xfreerdp `/pth` | RDP to WINTERFELL as Administrator with PtH | Windows blue login screen + policy denial dialog — recorded visually | ✅ |
| 4.6.02 | evil-winrm `-H` | Interactive PS session on WINTERFELL | `whoami=north\administrator`, `hostname=winterfell`, Win Server 2019, DA group enumeration | ✅ |
| 4.6.03 | evil-winrm | Read `C:\Windows\NTDS`, list `SYSVOL\Policies`, write/read `C:\Users\Public\GOAD_PWN.txt` | All RW confirmed; `ntds.dit` 20 MB listed | ✅ |
| 4.6.04 | smbclient PtH | Mirror SYSVOL share; grep for cpassword; list logon scripts | 17 files; found `script.ps1`, `secret.ps1` | ✅ |
| 4.6.05 | cat + pwsh + nxc | Read scripts, decrypt SecureString with embedded key, validate harvested cred | `jeor.mormont:_L0ngCl@w_`; `secret.ps1 → powerkingftw135`; `Pwn3d!` on CASTELBLACK | ✅ |
| 4.6.06 | impacket-secretsdump | Dump SAM + LSA + cached creds of CASTELBLACK using jeor.mormont (local admin) | 🎯 **sql_svc plaintext + MSCACHEv2 hashes + DPAPI keys + machine account keys** | ✅ |
| 4.6.07 | xfreerdp `/p:` (plaintext) | `xfreerdp /v:192.168.56.22 /u:jeor.mormont /d:north.sevenkingdoms.local /p:_L0ngCl@w_ /cert:ignore` — pre-cleared one of the existing CASTELBLACK sessions via WinRM `logoff 2` first | **RDP succeeded** — Windows desktop wallpaper visible, session-limit dialog presented (2-admin-RDP slot ceiling). Compared to 4.6.01: F-34 blocked *built-in Administrator via PtH*, while plaintext password on a different local-admin account works. | ✅ |

## Re-records performed

- **4.6.01** — first IMG_A/B extraction landed at `duration-3s` / `duration-0.3s` which is AFTER the 14-second xfreerdp timeout (the RDP window was already killed and the konsole was back). The Windows screen was only visible in the *middle* of the video. Manually re-extracted both stills from `t=14s` and `t=17s` (inside the xfreerdp window) — they now show the actual Windows policy-denial dialog.
- **4.6.04** — first try wrote SYSVOL files into a non-existent local dir because the `lcd` inside the smbclient `-c` script targeted a path that did not exist locally. Fixed: `mkdir -p` BEFORE invoking smbclient. Re-recorded with 17 files actually mirrored to `_loot/sysvol/…`.

## Loot delta from 4.6

```
_loot/
├── sysvol/                    (17 mirrored SYSVOL files including the two scripts)
├── castelblack.sam            (local SAM hashes incl. Administrator + vagrant)
├── castelblack.secrets        (LSA secrets — sql_svc plaintext, DPAPI keys, machine keys)
└── castelblack.cached         (MSCACHEv2 hashes of recent domain logons)
```

Final credentials in `/home/kali/Desktop/GOAD-DOC/4.2_initial-access/_loot/credentials.txt`:

```
NORTH.SEVENKINGDOMS.LOCAL\brandon.stark : iseedeadpeople            # AS-REP roast → john (4.2)
ESSOS.LOCAL\missandei : fr3edom                                     # AS-REP roast → john (4.2)
NORTH.SEVENKINGDOMS.LOCAL\jon.snow : iknownothing                   # Kerberoast → hashcat (4.3)
NORTH.SEVENKINGDOMS.LOCAL\Administrator : (NTLM b'dbd...ef4', AES…) # DCSync (4.5)
NORTH.SEVENKINGDOMS.LOCAL\krbtgt : (NTLM b'b5e...537', AES…)        # DCSync (4.5)  → Golden Ticket
NORTH.SEVENKINGDOMS.LOCAL\jeor.mormont : _L0ngCl@w_                 # SYSVOL plaintext (4.6) → local admin CASTELBLACK
NORTH.SEVENKINGDOMS.LOCAL\sql_svc : YouWillNotKerboroast1ngMeeeeee  # CASTELBLACK LSA (4.6) → finally cracked
+ secret.ps1 → powerkingftw135                                      # decrypted, no confirmed user yet
```

Net: **6 cracked plaintexts** (started with 0). All north user NTLM hashes + all north Kerberos keys + krbtgt + the SEVENKINGDOMS$ trust account hash. **Full DA on the north child domain** with three independent paths (S4U delegation → ticket, PtH Administrator hash, Golden Ticket).

## Deferred / not attempted in this run

- Crack the MSCACHEv2 hashes (`robb.stark`, `sql_svc`) — `sql_svc` already in plain so only `robb.stark` is interesting. Would use `hashcat -m 2100`.
- Use DPAPI machine/user keys to decrypt Chrome cookies, RDP saved creds, browser-stored creds on CASTELBLACK.
- Map jeor.mormont's exact rights on CASTELBLACK (is he a member of local Administrators directly, via a domain group, or via an Restricted Groups GPO?). BloodHound graph queries would answer.
- Attempt the `powerkingftw135` secret as a password against every known account (could be a password rotation for some service).

## Phase artifacts

```
4.6_domain-fun/
├── MANIFEST.md
├── _loot/
│   ├── sysvol/        (17 mirrored files incl. script.ps1 + secret.ps1)
│   ├── castelblack.sam
│   ├── castelblack.secrets
│   └── castelblack.cached
├── _helpers/
│   ├── winrm_admin_session.sh
│   ├── protected_paths.sh
│   ├── sysvol_scan.sh
│   ├── sysvol_decrypt.sh
│   └── (no helper for 4.6.01, 4.6.06 — they were single-command typewriter runs)
├── videos/   VID_4.6_{01..06}_<slug>.mp4   (HEVC 1080p30 CBR 40 Mbps, adaptive font, trimmed −0.5s)
├── images/   IMG_4.6_{01..06}_<slug>{a,b}.png
└── logs/     LOG_4.6_{01..06}_<slug>.txt
```
