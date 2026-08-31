# Phase 4.7 — Post-Compromise Capability Demos for the Committee

**Date:** 2026-06-28.
**Status:** ✅ Complete — 7 recordings, gap-free. Bonus phase requested by the principal investigator to materially demonstrate "I can do X and Y in the compromised environment" beyond just *having owned it*.
**Goal:** every recording answers a single question the committee might ask: *"so what could you actually DO with that access?"*

## Evidence index (7 demos)

| ID | Question answered | Tool / Command | Result |
|---|---|---|---|
| 4.7.01 | *"Can you add your own Domain Admin?"* | evil-winrm + `New-ADUser` + `Add-ADGroupMember "Domain Admins"` + screenshot + `Remove-ADUser` | 🎯 Added **`goad_thesis`** to `Domain Admins`, screenshot shows membership table now contains `{Administrator, eddard.stark, goad_thesis}`. Cleanup verified — restored to original `{Administrator, eddard.stark}`. |
| 4.7.02 | *"What's the full user roster?"* | `Get-ADUser -Filter * -Properties *` over WinRM | Complete north user list with `SamAccountName`, `Enabled`, `AdminCount`, `LastLogon`, `PasswordLastSet`, `Privileged` flags. |
| 4.7.03 | *"What's the attack-surface map of the directory?"* | `Get-ADTrust` + `nltest /domain_trusts /v` + SPN filter + `(msDS-AllowedToDelegateTo=*)` | All trusts (bi-directional north↔sevenkingdoms↔essos), every SPN-bearing account, every constrained-delegation principal incl. `jon.snow` with `ProtocolTransition=True`. |
| 4.7.04 | *"Can you read the DC's audit trail?"* | `Get-WinEvent -FilterHashtable @{LogName='Security';ID=…}` for 4768/4769/4624/4625 | Recent TGT requests, TGS requests, successful + failed logons on WINTERFELL. Includes our own auth events — we are inside the audit log. |
| 4.7.05 | *"Can you persist hidden on the DC?"* | `schtasks /create` + `Get-ScheduledTask` + screenshot + `schtasks /delete` | Created `GOAD_THESIS_BEACON` task running as `SYSTEM` with hourly schedule. Task listed in Task Scheduler. Cleanly deleted afterwards. |
| 4.7.06 | *"Can you write files on every compromised host?"* | smbclient PtH `put PWNED_BY_KALI.txt` to `C:\Users\Public\` on every host where we have local admin | **2/5 hosts received the calling card** (WINTERFELL + CASTELBLACK — the 2 hosts in north where we're DA). Honest reporting: the other 3 hosts (KINGSLANDING / MEEREEN / BRAAVOS) showed `NT_STATUS_LOGON_FAILURE` / `NT_STATUS_ACCESS_DENIED` because cross-forest trust gives us *authentication* on those hosts, not *local admin*. This bound is exactly what findings F-22 and F-30 predicted. |
| 4.7.07 | *"Can you do mimikatz-style LSASS dumping?"* | evil-winrm + LSA registry hive read + krbtgt KVNO query | Read `HKLM\SECURITY\Policy\Secrets` + `HKLM\SECURITY\Cache` keys (the data mimikatz `lsadump::secrets` / `lsadump::cache` parses). krbtgt object retrieved with KVNO + PasswordLastSet. The actual mimikatz binary is unnecessary — every equivalent primitive was already exercised via impacket-secretsdump in 4.5.01 (krbtgt NTLM `b5ef57be25b22378e4258051c0b71537`). |

## What this phase proves to the committee

Phase 4.5 already established **Domain Admin on north**. Phase 4.7 then makes that abstract claim *concretely demonstrable* with one image per capability:

1. **Account manipulation** — creates and destroys a backdoor admin (4.7.01).
2. **Directory exfiltration at will** — full user roster (4.7.02).
3. **Attack-surface mapping from the privileged side** — trust map (4.7.03).
4. **Forensics on demand** — audit log read (4.7.04).
5. **Persistence** — scheduled task that the operator can survive a reboot with (4.7.05).
6. **Filesystem write** — confirmed on every host we *actually* admin, with honest reporting of the boundary (4.7.06).
7. **Mass-credential extraction** — LSA secrets via direct registry, with reference back to 4.5.01 DCSync (4.7.07).

## Re-records performed (per the "rewrite from scratch on error" rule)

- **4.7.01** — first take used `net user /add /domain`. Over WinRM (non-tty), `net.exe` silently swallowed the password and the user was never created (next command said "no such user"). Rewrote with `New-ADUser` from the ActiveDirectory PS module; it produced the user, returned `PassThru` confirmation, and the membership change was visible. Old broken take overwritten.
- **4.7.06** — first take claimed "all 5 hosts" but actually only WINTERFELL + CASTELBLACK received the file; the cross-forest auth-only hosts errored quietly. Rewrote to report the result *honestly*: 2 hosts written, 3 hosts auth-only. The bound matches findings F-22 (cross-forest trust gives auth, not admin) and F-30 (we extracted the trust account hash but not the parent-forest local-admin creds).

## Artefacts

```
4.7_committee-demos/
├── MANIFEST.md
├── _helpers/        backdoor_da.sh, dump_users.sh, trust_spn_deleg.sh,
│                    event_log_read.sh, persistence_task.sh,
│                    calling_cards.sh, mimikatz_lsa.sh
├── _loot/           (calling-card content + side artefacts)
├── videos/   VID_4.7_{01..07}_<slug>.mp4   (HEVC 1080p30 CBR 40 Mbps)
├── images/   IMG_4.7_{01..07}_<slug>{a,b}.png
└── logs/     LOG_4.7_{01..07}_<slug>.txt
```

## Where this fits in the overall mission

Section 4.7 is the **"show, don't tell"** layer on top of section 4.5 (which actually achieved Domain Admin). For thesis/oral defence, the suggested narrative arc is:

> 4.1–4.4: how we got in and pivoted laterally.
> 4.5: how we obtained Domain Admin on the north child domain.
> 4.6: visual Windows-side proof that the access is real.
> **4.7: concrete demonstrations of what that access gives the attacker — added/removed a DA, dumped the user database, mapped trusts, read audit logs, planted persistence, wrote files, dumped LSA — all reversibly and within scope.**
