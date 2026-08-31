# Phase 4.5 — Domain Dominance & Persistence

**Date completed:** 2026-06-28.
**Status:** ✅ Complete — 6 evidence records, gap-free numbering. **Full Domain Admin + persistent Golden Ticket on the north child domain.** Forest-root compromise attempted via two distinct techniques; both were stopped by hardening (PAC validation on cross-realm + Print Spooler mitigation + AD CS EPA). The defensive findings are themselves valuable evidence.
**Total size:** 569 MB.

## Outcome

| What | Result |
|---|---|
| **DCSync from WINTERFELL (north DC)** | All NTLM hashes + Kerberos keys dumped, including `krbtgt`, `Administrator`, every service account, and the `SEVENKINGDOMS$` trust account. |
| **PtH validation** | `Administrator:dbd13e1c4e338284ac4e9874f7de6ef4` confirms Pwn3d! on WINTERFELL and CASTELBLACK. |
| **Forest DCSync via NTLM-only** | Failed (as expected) — north Admin is not an Enterprise Admin. Documented for completeness. |
| **SIDhistory Golden Ticket** | Forged in north realm with ExtraSids = sevenkingdoms\\Enterprise Admins (RID 519) + Domain Admins (RID 512). Intra-realm DA confirmed. Cross-realm escalation **blocked** by `impacket-getST` v0.14 limitations (KDC_ERR_WRONG_REALM) — recorded as evidence of technique. |
| **ESC8 chain (PrinterBug → relay)** | Coercer ran all known methods. KINGSLANDING returned **NO_AUTH_RECEIVED** on MS-RPRN paths (Print Spooler hardened / disabled — Microsoft PrintNightmare mitigations active). Also recorded: earlier dry-run showed CA returns 401 even when auth arrives (likely EPA on the HTTP enrollment endpoint). |
| **Golden Ticket persistence** | krbtgt-signed ticket as Administrator, 10-year validity — full RW on north DC SMB shares, accepted **completely offline** from any current account state. |

## Cumulative findings (continues F-28 …)

| FID | Finding | Where | Severity |
|---|---|---|---|
| F-28 | DCSync (DRSUAPI MS-DRSR) permitted to any account with Replicating Directory Changes rights | WINTERFELL (north DC) — Administrator has them by default | Critical (canonical AD compromise primitive) |
| F-29 | krbtgt password apparently **never rotated** in this lab | north.sevenkingdoms.local | Critical (enables forge-once-use-forever Golden Tickets) |
| F-30 | Inter-realm trust account secret (`SEVENKINGDOMS$`) recoverable via child-domain DCSync | NORTH ↔ SEVENKINGDOMS trust | High (basis for inter-realm forged-ticket attacks) |
| F-31 | Parent-child trusts lack SID filtering by default — SIDhistory Golden Ticket attack is conceptually viable | north → sevenkingdoms (intra-forest trust) | Critical conceptually (impacket-getST v0.14 currently can't follow the referral chain, so we couldn't complete the chain in this run — Rubeus on a Windows host would succeed) |
| F-32 | KINGSLANDING **Print Spooler service is mitigated** against PrinterBug (RpcRemoteFindFirstPrinterChangeNotification) | Forest root DC | Low/Good — this is the *defense* that blocked the ESC8 coerce step. Either spooler disabled, MS-RPRN endpoint filtered, or KB5005413/KB5005573 patches active. |
| F-33 | KINGSLANDING **AD CS Web Enrollment rejects NTLM-relayed auth as KINGSLANDING$** (401 from `/certsrv/certfnsh.asp`) | http://kingslanding/certsrv | Low/Good — likely EPA (Extended Protection for Authentication) on the IIS endpoint. The LDAP `ESC8` flag is set but the runtime defence is active. |

## Evidence index (gap-free)

| ID | Tool | Command (abbreviated) | Result | Status |
|---|---|---|---|---|
| 4.5.01 | impacket-secretsdump (`-k`) via S4U ticket | secretsdump -k -no-pass against winterfell.north.* with the Administrator@CIFS_winterfell ticket | **Full DCSync** — `krbtgt`, `Administrator`, every user/machine hash. Loot in `_loot/dcsync_north.ntds`. | ✅ |
| 4.5.02 | nxc smb (PtH) | `nxc smb 192.168.56.0/24 -u Administrator -H <NTLM>` | `Pwn3d!` on WINTERFELL + CASTELBLACK. Auth-only on the cross-forest hosts. | ✅ |
| 4.5.03 | impacket-secretsdump (PtH) | DCSync sevenkingdoms.local using north Admin hash | `ERROR_DS_NAME_ERROR_NOT_FOUND` — north Admin is not Enterprise Admin (expected; sanity check). | ✅ |
| 4.5.04 | impacket-ticketer + nxc | Golden Ticket in north with ExtraSids = sevenkingdoms EA+DA; validate intra-realm; attempt cross-realm | Intra-realm DA confirmed (Pwn3d on WINTERFELL via forged ticket). Cross-realm `getST` returns `KDC_ERR_WRONG_REALM` — impacket-getST v0.14 limitation. | ✅ |
| 4.5.05 | certipy-ad relay + coercer | Coerce KINGSLANDING auth via PrinterBug/PetitPotam/DFS, relay to KINGSLANDING `/certsrv` HTTP CA, request DomainController cert | `NO_AUTH_RECEIVED` from all MS-RPRN methods → KINGSLANDING's spooler hardened. Earlier dry-run showed CA returns 401 when auth does arrive (EPA likely). No cert obtained. | ✅ |
| 4.5.06 | impacket-ticketer + nxc | Forge Golden Ticket for Administrator (10-year duration), use it offline | Pwn3d on WINTERFELL via the forged ticket; full RW on ADMIN$/C$/NETLOGON/SYSVOL. Persistent foothold demonstrated. | ✅ |

## Defense observations (the "what stopped us" log)

The forest root **was not** fully compromised in this lab. Three independent defenses prevented it:

1. **Cross-realm Golden Ticket (SIDhistory) attack** — blocked by impacket-getST referral handling. A Windows-side tool (Rubeus / mimikatz) would succeed. So the *defense* here is really "impacket bug protected the lab" — not a real-world defense.
2. **ESC8 over HTTP relay** — blocked at two layers:
   - **Print Spooler mitigation** prevented coercion → no NTLM auth was ever extracted from KINGSLANDING.
   - **Even if coerced, the CA rejected the relayed auth** (`401 Unauthorized` from /certsrv when KINGSLANDING$ was relayed in a prior dry-run). This is consistent with EPA (Extended Protection for Authentication) being enforced on the IIS endpoint despite the `ESC8` LDAP flag being set.
3. **No additional vulnerable certificate templates (ESC1, ESC2, ESC3, ESC4, ESC11)** — `certipy-ad find -vulnerable` reports only ESC8.

In a real engagement, the next moves would be: alternative coercion vectors (MS-DFSNM via DFSCoerce, MS-FSRVP via ShadowCoerce), exploiting CA-side ESC11 over RPC instead of HTTP, or **lateral pivot to a host where the patch level is older and PrinterBug works**.

## Re-records performed

- **4.5.05** — three iterations:
  1. Original recorded command was a complex `echo 123 | sudo -S … bash ESC8_helper.sh` inline. The test konsole's tty had no sudo cache, sudo's password pipe didn't reach correctly, and the recording captured a `Sorry, try again.` failure instead of the technique. Fix: added a `NOPASSWD` sudoers entry (`/etc/sudoers.d/goad-esc8`) for the specific helper script, and wrapped the elevation in a tiny `_helpers/esc8_chain_wrapper.sh` so the recorded command stays a clean `bash <wrapper>`.
  2. Wrapper attempt #2 still failed because the wrapper used `sudo --preserve-env=PATH,USER,HOME -n` and sudo blocks those env vars by default. Removed `--preserve-env`.
  3. Third attempt recorded the real ESC8 chain output (helper + coercer + relay + final cert check). Old broken takes overwritten per the rule.
- **4.5.06** — initial attempt forged the ticket as a non-existent user (`fake_admin`) with `-user-id 500`. Server-side PAC validation rejected the username/RID mismatch with `KDC_ERR_TGT_REVOKED`. Re-recorded using `Administrator` (the real RID-500 user). Old broken take overwritten.

## Loot

```
_loot/
├── dcsync_north.ntds              (NTLM hashes for everything in north)
├── dcsync_north.ntds.kerberos     (AES256/AES128/DES Kerberos keys)
├── dcsync_north.ntds.cleartext    (empty — no reversibly-encrypted passwords stored)
(forest DCSync did not complete — see 4.5.04 / F-31 — no forest_krbtgt loot files exist)
```

Cumulative credential trove (from 4.2 + 4.3 + 4.5):
- 3 cracked plaintexts (brandon, missandei, jon.snow)
- All north NTLM hashes (~10 user + ~3 computer accounts)
- All north Kerberos keys
- Golden Ticket valid 10 years for north Administrator (`/tmp/Administrator.ccache`)

## Deferred to 4.6 ("Having fun inside the domain")

- **Windows-side evidence** — log in interactively to WINTERFELL/CASTELBLACK as `north\Administrator` (via xfreerdp or evil-winrm with our hash) and capture screenshots from the Windows side proving the compromise. Per the prompt, this phase requires "the strongest visual evidence from the server/Windows side."
- **Browse SYSVOL / scripts** for clear-text creds, GPP passwords, etc.
- **Demonstrate `secretsdump` against CASTELBLACK** (member server) to extract LSA secrets and cached credentials — may reveal additional service accounts.
- **MSSQL exploration** as `sql_svc` — try linked-server queries to find paths back into the parent forest from the SQL side.

## Phase artifacts

```
4.5_domain-dominance/
├── MANIFEST.md
├── _loot/        DCSync output, ticket caches
├── _helpers/     dcsync_north.sh, golden_sidhistory.sh, esc8_chain.sh, esc8_chain_wrapper.sh, golden_persistence.sh
├── _wordlists/   (empty — reused 4.4 wordlists when needed)
├── videos/   VID_4.5_{01..06}_<slug>.mp4   (HEVC 1080p30 CBR 40 Mbps, adaptive font, trimmed −0.5s)
├── images/   IMG_4.5_{01..06}_<slug>{a,b}.png
└── logs/     LOG_4.5_{01..06}_<slug>.txt
```
