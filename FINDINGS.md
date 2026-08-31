# Finding Register — F-01 … F-41

41 findings from the GOAD engagement, each rated by severity, described, paired with a Windows detection signal, and given a concrete mitigation. Findings marked **Defense** (F-32, F-33, F-34) document controls that **worked** — they are included because an honest engagement report records what stopped the attacker as carefully as what succeeded.

For the full narrative context of each finding, see [FINAL_REPORT.md](GOAD-DOC/FINAL_REPORT.md).

---

## Severity scale

| Label | Meaning |
|:--|:--|
| **Critical** | Direct path to privileged access or credential compromise; no additional steps needed |
| **High** | Significant risk; requires one or two additional steps to reach privilege |
| **Medium** | Contributes to an attack chain; limited impact in isolation |
| **Low** | Informational; no direct exploitability on its own |
| **Defense** | A control that actively blocked or limited attack progress |

---

## Reconnaissance findings (Phase 4.1)

### F-01 — SMBv1 enabled on MEEREEN and BRAAVOS
**Severity:** High

**Description:** Both `essos.local` member servers responded to SMBv1 negotiation. SMBv1 is a legacy protocol with known critical vulnerabilities and no security improvements. It should be disabled on all modern Windows systems.

**Detection signal:** Audit SMB protocol version usage via `Get-SmbServerConfiguration` (check `EnableSMB1Protocol`). Event 3000 in the SMB Server operational log when SMBv1 connections are made.

**Mitigation:** Disable SMBv1 via Group Policy (`Set-SmbServerConfiguration -EnableSMB1Protocol $false`) and enforce via GPO. Verify with `Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`.

---

### F-02 — SMB signing disabled on CASTELBLACK and BRAAVOS
**Severity:** High

**Description:** Both member servers had SMB signing set to `False` (`signing:False` in `nxc smb` output). Without signing, SMB sessions are vulnerable to relay attacks — an intercepted authentication can be replayed to a different host.

**Detection signal:** No native Windows event fires for unsigned SMB per-session. Monitor at the network layer (IDS rule on SMB negotiate response with `SecurityMode = 0`). Audit via `Get-SmbServerConfiguration | Select RequireSecuritySignature`.

**Mitigation:** Set `RequireSecuritySignature = True` via GPO (`Microsoft network server: Digitally sign communications (always)`). Enforce on both server and client sides.

---

### F-03 — SMB null authentication accepted on all three DCs
**Severity:** Medium

**Description:** `nxc smb --shares` with empty credentials returned a response from all three domain controllers. While share enumeration itself was blocked by `RestrictAnonymousSAM` hardening (F-32 equivalent for SMB), the null session was accepted at the transport level, confirming the DCs respond to unauthenticated SMB connections.

**Detection signal:** Event 4624 with Logon Type 3, Authentication Package `NTLM`, Account Name `ANONYMOUS LOGON`. Filter for source IPs that are not domain-joined.

**Mitigation:** Set `RestrictAnonymous = 2` and `RestrictAnonymousSAM = 1` via GPO (Security Options). These were already set on the DCs (anonymous user/share enumeration was denied), but the transport-level null session should also be blocked at the firewall layer by restricting port 445 to domain-joined hosts only.

---

### F-04 — Anonymous LDAP rootDSE disclosure
**Severity:** Low

**Description:** An anonymous `ldapsearch` against port 389 returned the rootDSE, including the domain naming context, forest functional level (7 = Server 2016), and SASL mechanisms. This is standard LDAP behaviour but provides an unauthenticated attacker with domain structure information.

**Detection signal:** Event 2886 / 2887 in the Directory Service log when LDAP signing is not enforced. No per-query event for anonymous rootDSE reads by default.

**Mitigation:** Enforce LDAP signing and channel binding (`LdapEnforceChannelBinding = 2`, `LDAPServerIntegrity = 2` via GPO). Consider firewall-restricting port 389 to domain-joined hosts. Note: rootDSE disclosure from anonymous LDAP is a design characteristic of Active Directory — full suppression requires disabling anonymous LDAP entirely.

---

### F-05 — Domain SID disclosable via SMB RPC (lsaquery)
**Severity:** Low

**Description:** `enum4linux-ng -A` retrieved the full domain SID (`S-1-5-21-723248881-2498680320-1357066216`) via the LSARPC named pipe. The SID is used in subsequent steps to construct targeted Kerberos and BloodHound queries.

**Detection signal:** Event 4661 (Object handle requested) on the SAM/LSA object when SAM auditing is enabled. The access is anonymous and may not trigger a 4624 logon event if the null session is at transport layer only.

**Mitigation:** `RestrictAnonymous = 2` (already applied on DCs). Ensure the LSARPC named pipe is not accessible to null sessions by also setting `NullSessionPipes` to an empty value in GPO.

---

### F-06 — Anonymous Kerberos AS-REQ user enumeration
**Severity:** Medium

**Description:** `kerbrute userenum` sent AS-REQ packets without a password to the KDC. The KDC's response distinguishes between a valid username (error `KDC_ERR_PREAUTH_REQUIRED`) and an invalid one (error `KDC_ERR_C_PRINCIPAL_UNKNOWN`), enabling unauthenticated username enumeration of all 22 valid accounts across three domains.

**Detection signal:** Event 4768 with Result Code `0x6` (`KDC_ERR_C_PRINCIPAL_UNKNOWN`) for non-existent accounts; `0x19` (`KDC_ERR_PREAUTH_REQUIRED`) for valid accounts. A high volume of 0x6 events from a single source in a short window indicates enumeration.

**Mitigation:** There is no configuration that prevents this by default in standard Kerberos. Mitigations: (1) rate-limit or geo-block port 88 at the network perimeter; (2) SIEM rule to alert on > N 0x6 events per source IP per minute; (3) consider Azure AD Password Protection or equivalent to prevent weak passwords that would be vulnerable once usernames are known.

---

### F-07 — `sql_svc` service account present in both child domains
**Severity:** High

**Description:** The `sql_svc` account exists in both `north.sevenkingdoms.local` and `essos.local` with a registered SPN, making it a cross-forest kerberoast target. Service accounts with SPNs are by definition enumerable and targetable without any special privilege.

**Detection signal:** Event 4769 (Kerberos Service Ticket request) with Ticket Encryption Type `0x17` (RC4) or `0x12` (AES256) against the `sql_svc` SPN. Unusual requestors (non-SQL hosts) or unusual hours warrant alerting.

**Mitigation:** Use a **Group Managed Service Account (gMSA)** for SQL services. gMSA passwords are 120 characters, auto-rotated by the DC, and cannot be retrieved even by a DA via DCSync (the password is constructed from the gMSA key). If a regular service account must be used, enforce a strong password (> 25 characters, random) and rotate it regularly.

---

### F-08 — RDP (port 3389) exposed on every host
**Severity:** Medium

**Description:** Remote Desktop is reachable from the attacker workstation on all five GOAD VMs. In a production environment this would represent unnecessary attack surface; in a flat AD network it means any credential compromise can be immediately exercised for interactive access.

**Detection signal:** Event 4624, Logon Type 10 (RemoteInteractive). Event 1149 in the TerminalServices-RemoteConnectionManager operational log on successful RDP connection.

**Mitigation:** Restrict RDP access via Windows Firewall GPO to specific management IP ranges or a dedicated jump host. Enable Network Level Authentication (NLA). Consider disabling RDP entirely on servers where it is not operationally required.

---

### F-09 — WinRM (port 5985) exposed on every host
**Severity:** Medium

**Description:** Windows Remote Management is reachable on all five hosts. WinRM is used for remote PowerShell sessions and `evil-winrm`. While neither the initial foothold accounts nor the domain admin (via built-in Administrator) had WinRM access through policy restrictions, WinRM remained an active lateral movement surface.

**Detection signal:** Event 4624, Logon Type 3 with Authentication Package `Kerberos` or `NTLM`, Process Name `wsmprovhost.exe`. Also visible in the PowerShell operational log (Event 400/403 for session start/end).

**Mitigation:** Restrict WinRM via GPO (`WinRM Service` → `Allow remote server management through WinRM` → restrict to specific management subnets). Require HTTPS (port 5986) with a valid certificate. Apply `Remote Management Users` group membership sparingly.

---

### F-10 — MSSQL 2019 reachable on CASTELBLACK and BRAAVOS
**Severity:** High

**Description:** Microsoft SQL Server is listening on port 1433 on both member servers and accepts Kerberos authentication. A domain user with the appropriate MSSQL role (F-25) can execute OS-level commands via `xp_cmdshell`.

**Detection signal:** SQL Server Audit events (if enabled): login events, `xp_cmdshell` executions. Windows: Event 4624 for the SQL service logon. Network: anomalous connections to 1433 from non-application hosts.

**Mitigation:** Restrict port 1433 via Windows Firewall to specific application server IPs only. Audit and revoke excessive SQL roles (F-25). Enable SQL Server Audit and alert on `xp_cmdshell` calls. Disable `xp_cmdshell` if not required (`EXEC sp_configure 'xp_cmdshell', 0`).

---

## Initial-access findings (Phase 4.2)

### F-11 — AS-REP roastable accounts: `brandon.stark` and `missandei`
**Severity:** Critical

**Description:** Both accounts had `UF_DONT_REQUIRE_PREAUTH` set in their `userAccountControl` attribute. This flag disables Kerberos pre-authentication, allowing any unauthenticated host to request an AS-REP for the account. The encrypted portion of the response can be taken offline and cracked without any interaction with the domain.

**Detection signal:** Event 4768 with Pre-Authentication Type `0x0` (no pre-auth) for the target account. This is a near-perfect indicator — legitimate authentications use pre-auth type `0x2` (encrypted timestamp) or `0x11`/`0x17` (Kerberos).

**Mitigation:** Remove the `UF_DONT_REQUIRE_PREAUTH` flag from all accounts that do not have a documented operational requirement for it (`Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}`). Enforce Kerberos pre-authentication domain-wide. Where a legacy application genuinely requires this flag, compensate with a very strong password and enhanced monitoring.

---

### F-12 — Weak passwords on AS-REP roastable accounts
**Severity:** Critical

**Description:** Both cracked passwords (`iseedeadpeople`, `fr3edom`) appear in the rockyou.txt wordlist and were cracked in under one second with `john`. The combination of AS-REP roastability (F-11) and a weak password means the accounts are trivially compromised by any attacker who can reach port 88.

**Detection signal:** No Windows event fires for a successful offline dictionary attack. The detection window is the 4768 event at collection time (F-11). Enforce strong passwords to close the offline attack surface regardless.

**Mitigation:** Enforce a minimum password length of 15+ characters and ban common passwords via Azure AD Password Protection (on-premises agent available). Combine with the F-11 mitigation — even a strong password is preferable to having the flag set at all.

---

### F-13 — Cross-forest authentication via bi-directional trust
**Severity:** Medium

**Description:** Credentials compromised in `north.sevenkingdoms.local` authenticated successfully on `essos.local` hosts (and vice versa) due to the bi-directional inter-forest trust. This means a single foothold gives immediate SMB/LDAP reach across both forests without additional exploitation steps.

**Detection signal:** Event 4768 / 4769 on the trusting domain's DC when a cross-realm TGT referral is issued (referral TGT visible as Ticket Options including `forwarded`). Cross-forest authentications are identifiable by the presence of the trusted domain's realm name in the logon event.

**Mitigation:** Review whether the bi-directional trust is operationally required. If one-directional access suffices, convert to a one-way trust. Enable **SID Filtering** (Quarantine) on external trusts to prevent SIDhistory-based escalation across the trust boundary. See also F-31.

---

### F-14 — AD CS CertEnroll share exposed on KINGSLANDING
**Severity:** High

**Description:** The `CertEnroll` SMB share and the `/certsrv` IIS endpoint were visible to any authenticated domain user, confirming an active Certificate Authority. This was the entry point for the ESC8 enumeration in phase 4.3.

**Detection signal:** Event 4656 / 4663 (Object access) on the CertEnroll share. CA Manager audit log (Certificate Services events 4870–4882) when certificate requests arrive.

**Mitigation:** Restrict access to `/certsrv` and the CertEnroll share to users who genuinely require certificate enrollment. Enable HTTPS with EPA (Extended Protection for Authentication) on the IIS endpoint — this was already configured on KINGSLANDING and successfully blocked the ESC8 relay (F-33). Audit certificate templates for over-permissive enrollment rights (F-21).

---

### F-15 — NETLOGON and SYSVOL readable by any domain user
**Severity:** Low (informational)

**Description:** The `NETLOGON` and `SYSVOL` shares are readable by all authenticated domain users by design. This is expected behaviour in Active Directory. However, it enables any compromised account to read scripts, GPO files, and other content stored there — which in this engagement led directly to F-35 (plaintext credentials in a logon script).

**Detection signal:** Audit Object Access on SYSVOL (Event 4663) with process name `smbclient.exe` or `robocopy.exe` from non-management hosts. Alert on bulk reads of `.ps1` files from SYSVOL by non-administrative accounts.

**Mitigation:** The share permissions cannot be restricted without breaking domain functionality. The real mitigation is not to store secrets in SYSVOL (F-35 mitigation). Audit SYSVOL contents regularly for scripts containing credentials, scheduled tasks with embedded passwords, or GPP passwords.

---

### F-16 — No account lockout policy
**Severity:** Medium

**Description:** Sequential failed logon attempts during the password spray phase did not lock any account. With no lockout threshold, an attacker can spray passwords indefinitely at a low rate without risk of denial-of-service to legitimate users.

**Detection signal:** Event 4625 (Failed logon) — a statistical spike in 4625 events from a single source across multiple accounts indicates a spray attempt. Event 4740 (Account locked out) — absence of this event despite many 4625 events confirms no lockout policy.

**Mitigation:** Configure Account Lockout Policy via GPO: Threshold 5–10 invalid attempts, Observation Window 15–30 minutes, Lockout Duration 15 minutes. In environments where lockout causes operational disruption, use a `BadPwdCount` SIEM alert at threshold − 1 as an early-warning signal instead.

---

## Privilege-escalation findings (Phase 4.3)

### F-17 — Three accounts with registered SPNs (kerberoastable)
**Severity:** Critical

**Description:** `sansa.stark`, `jon.snow`, and `sql_svc` (in both domains) had SPNs registered against their accounts, making them targetable for Kerberoasting. Any authenticated domain user can request a service ticket for an SPN; the encrypted portion can be taken offline and cracked.

**Detection signal:** Event 4769 (Kerberos Service Ticket request) with Ticket Encryption Type `0x17` (RC4-HMAC) — RC4 TGS requests from user accounts are unusual and nearly always indicate Kerberoasting. AES tickets (type `0x12`) are harder to distinguish but still auditable via the requestor account.

**Mitigation:** Use **gMSA** for all service accounts with SPNs. Where gMSA is not feasible: enforce passwords > 25 characters on all SPN accounts; enable AES-only Kerberos for service accounts (`msDS-SupportedEncryptionTypes = 24`); alert on RC4 TGS requests for user accounts.

---

### F-18 — Weak password on `jon.snow`
**Severity:** Critical

**Description:** `jon.snow`'s password (`iknownothing`) is a culturally obvious choice that appeared in targeted wordlists and was cracked by `hashcat` in the engagement. Despite AES-only Kerberos enforcement (F-19), the password was weak enough to fall to a targeted wordlist attack.

**Detection signal:** No Windows event for a successful offline crack. The detection window is the 4769 event at TGS collection time. Enforce a strong-password policy to close the offline attack surface.

**Mitigation:** Enforce a minimum 15+ character password for `jon.snow` immediately. Move the account to gMSA (F-17 mitigation). Rotate all passwords for kerberoastable accounts as a priority.

---

### F-19 — AES-only Kerberos on most service accounts
**Severity:** Low

**Description:** The KDC refused RC4 (`KDC_ERR_ETYPE_NOSUPP`) for most service accounts. This is a positive security control — AES TGS hashes take significantly longer to crack than RC4. However, it did not prevent the attack; the engagement worked around it by first obtaining a TGT and then requesting the TGS using `-k -no-pass`. When the underlying password is weak (F-18), AES encryption merely slows the crack rather than preventing it.

**This finding is informational — the control is worth keeping but must be paired with strong passwords.**

**Detection signal:** N/A — this is a working defence.

**Mitigation:** Maintain AES-only Kerberos. Combine with gMSA or strong randomly generated passwords to make the offline crack infeasible even against AES.

---

### F-20 — AD CS ESC8: Web Enrollment over HTTP on KINGSLANDING
**Severity:** Critical *(actual exploit blocked — see F-32 and F-33)*

**Description:** `certipy-ad find -vulnerable` identified the `SEVENKINGDOMS-CA` certification authority as vulnerable to ESC8 — HTTP-based Web Enrollment without Extended Protection for Authentication (EPA), in combination with LDAP/LDAPS signing not enforced. If a machine account authentication could be coerced and relayed to the CA's `/certsrv` endpoint, a certificate for that machine account (e.g. `KINGSLANDING$`) could be issued and used to obtain its NTLM hash or a TGT — giving Domain Admin on the forest root. **This chain was actively blocked** by two independent controls (F-32: Print Spooler mitigation; F-33: EPA on the IIS endpoint).

**Detection signal:** Event 4886 (Certificate requested) and 4887 (Certificate issued) in Certificate Services log. Anomalous machine-account certificate requests (where the subject is a computer account and the requestor is a different host) warrant immediate investigation.

**Mitigation:** The controls that blocked this attack (F-32, F-33) should be maintained and documented. Additionally: enforce LDAP channel binding and signing on the CA host; require HTTPS for the `/certsrv` endpoint; audit certificate template enrollment rights (F-21); consider deploying a CA firewall that restricts who can reach `/certsrv`.

---

### F-21 — Wide enrollment rights on certificate templates
**Severity:** High

**Description:** Several certificate templates permitted enrollment by broad groups (e.g. `Domain Users`, `Authenticated Users`). While ESC8 was the primary finding against this CA, overly permissive template enrollment rights can enable ESC1, ESC2, and ESC4 attack paths independently of the ESC8 chain.

**Detection signal:** `certipy-ad find` or `Certify.exe find /vulnerable` in your audit pipeline. Review `Enrollment Rights` and `Extended Key Usage` on all templates. No native Windows event fires for template misconfiguration — this requires proactive auditing.

**Mitigation:** Audit all certificate templates via `certipy-ad find` or the ADCS MMC. Remove `Domain Users` / `Authenticated Users` from enrollment rights on templates that grant code-signing, smart-card logon, or client authentication EKU. Apply enrollment rights only to the groups that operationally require them.

---

### F-22 — Bi-directional inter-forest trust amplifies blast radius
**Severity:** Medium

**Description:** The bi-directional trust between `sevenkingdoms.local` and `essos.local` means that a foothold in either forest immediately provides SMB/LDAP/Kerberos authentication reach into the other. Three of the five GOAD hosts (KINGSLANDING, MEEREEN, BRAAVOS) were reachable for authentication but not for local-admin write operations, because local admin scope on those hosts was not obtained in this engagement.

**Detection signal:** Cross-forest authentication events appear as 4768/4769 on the trusting domain's DC with the ticket issued to a principal from the trusted forest. Alert on cross-forest TGT referrals outside business hours or from unusual source accounts.

**Mitigation:** Enable SID filtering (Quarantine) on the inter-forest trust if cross-forest administration is not required. Review whether the trust needs to be bidirectional — if traffic flows only one direction operationally, convert to a one-way trust to limit the blast radius.

---

## Lateral-movement findings (Phase 4.4)

### F-23 — Constrained delegation with Protocol Transition on `jon.snow`
**Severity:** Critical

**Description:** `jon.snow`'s account has `TRUSTED_TO_AUTH_FOR_DELEGATION` (Protocol Transition) set, allowing it to obtain a Kerberos service ticket for any user — including privileged accounts — to any service in its delegation list, without needing that user's credentials. This is the most powerful delegation type in AD.

**Detection signal:** Event 4769 (Kerberos Service Ticket Requested) with `Transited Services` field populated (indicates S4U2Proxy). The requestor will be the delegating account (`jon.snow`) and the target will be the impersonated user (`Administrator`). Alert on any S4U2Proxy ticket request for high-value targets (Domain Admins, krbtgt).

**Mitigation:** Remove `TRUSTED_TO_AUTH_FOR_DELEGATION` from `jon.snow` unless there is a documented operational requirement. If delegation is genuinely needed, use resource-based constrained delegation (RBCD) scoped to specific services rather than Protocol Transition. Mark sensitive accounts (Domain Admins, krbtgt) as `Account is sensitive and cannot be delegated`.

---

### F-24 — Delegation target is the DC itself (`CIFS/winterfell`)
**Severity:** Critical

**Description:** `jon.snow`'s constrained delegation list includes `CIFS/winterfell.north.sevenkingdoms.local` — the child domain's own DC. Combining F-23 (Protocol Transition) with a delegation target that is the DC means a single `getST` + `secretsdump` call is sufficient to move from a compromised user account to full Domain Admin on the child domain.

**Detection signal:** Same as F-23. Additionally: Event 4624 on WINTERFELL with Logon Type 3, Account Name `Administrator`, Authentication Package `Kerberos`, and the logon originating from the `jon.snow` host — this pattern (Administrator logon sourced from a non-admin host via Kerberos) is anomalous.

**Mitigation:** Remove `CIFS/winterfell` from `jon.snow`'s delegation list. Review all constrained delegation lists: any account whose delegation target is a DC should be treated as a critical finding. Move the service to gMSA and configure RBCD at the resource (DC) level rather than on the user account.

---

### F-25 — Domain user `jon.snow` is sysadmin on CASTELBLACK MSSQL
**Severity:** Critical

**Description:** `jon.snow` has the `sysadmin` role on the CASTELBLACK SQL Server instance. A SQL sysadmin can enable and execute `xp_cmdshell`, which runs OS commands in the context of the SQL service account (`north\sql_svc`). This gives OS-level code execution on CASTELBLACK without any exploitation of a vulnerability — it is a configuration issue.

**Detection signal:** SQL Server Audit event for role membership change or `xp_cmdshell` execution. Windows: Event 4688 (Process created) with Parent Process `sqlservr.exe` and `xp_cmdshell`-spawned child processes (e.g. `cmd.exe`, `powershell.exe`). Alert on any child process of the SQL service that is a command interpreter.

**Mitigation:** Revoke `sysadmin` from `jon.snow` and all other non-DBA user accounts on MSSQL. Apply the principle of least privilege to SQL roles. Disable `xp_cmdshell` at the instance level if not required (`EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE`).

---

### F-26 — MSSQL accepts NTLM without signing required
**Severity:** Medium

**Description:** `nxc mssql` reported `Encryption:False` and `EncryptionReq:False` on the MSSQL instances. Without encryption and signing enforced on the SQL connection, NTLM authentication to MSSQL is vulnerable to relay attacks from the same network segment.

**Detection signal:** Network-layer IDS rule: NTLM AUTHENTICATE message on port 1433 from a host that is not the expected application server. No native Windows event distinguishes signed from unsigned MSSQL connections without SQL Audit enabled.

**Mitigation:** Set `Force Encryption = Yes` in SQL Server Configuration Manager (`SQL Server Network Configuration → Protocols → Force Encryption`). This requires a valid TLS certificate on the SQL Server. Also enforce Kerberos authentication (remove NTLM from the allowed list for the SQL service account) where the application stack supports it.

---

### F-27 — Cross-forest Kerberos referral works without re-authentication
**Severity:** Medium

**Description:** A TGT obtained in `north.sevenkingdoms.local` was used to obtain a cross-realm referral TGT, which then authenticated successfully against `meereen.essos.local` resources without prompting for additional credentials. This is expected behaviour for a properly configured inter-forest trust and confirms the trust is operationally active.

**Detection signal:** Event 4768 on the foreign forest's DC with the ticket requesting principal identified as a cross-realm account (the `@north.sevenkingdoms.local` realm will appear in the ticket). Monitor for unexpected cross-forest access by non-administrative accounts.

**Mitigation:** No technical fix — this is how Kerberos trusts are designed to work. Mitigate via access control: ensure that resources in each forest are explicitly permissioned and that cross-forest group membership is audited and minimised.

---

## Domain-dominance findings (Phase 4.5)

### F-28 — DCSync permitted to Administrator (canonical primitive)
**Severity:** Critical

**Description:** Once Domain Admin membership was obtained (via constrained delegation + impersonation), `impacket-secretsdump` performed a full DCSync of the `north.sevenkingdoms.local` domain via the DRSUAPI replication protocol, extracting every user NTLM hash, AES key, and the krbtgt secret. DCSync requires `DS-Replication-Get-Changes-All` rights, which are granted to Domain Admins by default.

**Detection signal:** Event 4662 (An operation was performed on an object) with Object Type `domainDNS`, Properties `{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}` (`DS-Replication-Get-Changes-All`) or `{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}`. Requests from non-DC computer accounts for these properties are anomalous.

**Mitigation:** The permission itself cannot be removed from Domain Admins without breaking replication. Detection is the primary control. Alert on Event 4662 matching the replication GUIDs from any host that is not a known DC. Tier your administration model (Tier 0/1/2) to reduce the number of accounts that can reach DA. Enable Protected Users security group for high-value accounts.

---

### F-29 — `krbtgt` password apparently never rotated
**Severity:** Critical

**Description:** The krbtgt account's password had not been rotated during the lab's lifetime. Knowing the krbtgt AES key allows forging arbitrary Golden Tickets — Kerberos TGTs that claim any identity, any group membership, with any validity period — entirely offline. The forged ticket in this engagement was given a 10-year validity. Rotating krbtgt invalidates all outstanding Golden Tickets.

**Detection signal:** Forged Golden Tickets bypass normal AD authentication — there is no logon event that confirms the forgery. Detectable indirectly: Event 4769 or 4624 where the ticket's service name or encryption type does not match the DC's expectations; Microsoft Defender for Identity / ATA generates a "Golden Ticket activity" alert by cross-checking the ticket's PAC against the DC's krbtgt key version.

**Mitigation:** Rotate the krbtgt password **twice** in succession (to invalidate tickets encrypted with both the current and previous key). Schedule a regular rotation cadence (e.g. every 180 days). The Microsoft `New-KrbtgtKeys.ps1` script performs the rotation safely in a phased manner. After rotation, re-run the detection baseline.

---

### F-30 — Inter-realm trust account secret (`SEVENKINGDOMS$`) recoverable via child DCSync
**Severity:** High

**Description:** The DCSync of the child domain (`north.sevenkingdoms.local`) yielded the hash of the `SEVENKINGDOMS$` trust account. This account's secret is the shared secret between the parent and child domain for cross-realm ticket issuance. Knowing it gives an attacker the ability to issue cross-realm referral tickets directly, bypassing the need to compromise the parent DC.

**Detection signal:** Same as F-28 — the trust account hash appears in the DCSync output. No specific event fires for trust account hash extraction vs. user account hash extraction.

**Mitigation:** This is a consequence of DA compromise on the child domain — the trust account is always recoverable by a child DA. The primary mitigation is preventing child DA compromise in the first place (F-11, F-17, F-23, F-24). Secondary: enable SID filtering on the trust (F-22, F-31 mitigations) to limit what the trust account can be used for even if recovered.

---

### F-31 — Parent-child trust lacks SID filtering — SIDhistory escalation viable
**Severity:** Critical *(demonstrated conceptually; cross-realm ticket leg incomplete due to impacket v0.14 limitation)*

**Description:** By default, parent-child trusts in Active Directory do not enforce SID filtering (Quarantine). A child domain DA can forge a Golden Ticket that includes SIDhistory entries pointing to parent-forest high-privilege groups (Enterprise Admins, root Domain Admins). The parent DC honours these because it trusts the child's TGT issuance without verifying that the claimed SID history is legitimate. In this engagement the technique was demonstrated to the point of a valid forged ticket; the cross-realm referral leg failed due to an impacket-getST v0.14 bug (`KDC_ERR_WRONG_REALM`) that would not occur with Windows-side tooling (Rubeus) or a newer impacket build.

**Detection signal:** Microsoft Defender for Identity / ATA: "Forged PAC" or "SIDhistory injection" alert. Event 4769 on the root DC with the claimed ticket containing SIDhistory outside the expected child-domain SID range (detectable via PAC inspection).

**Mitigation:** Enable **SID Filtering (Quarantine)** on the parent-child trust: `netdom trust north.sevenkingdoms.local /domain:sevenkingdoms.local /quarantine:yes`. Note: this can break legitimate cross-domain group membership if the parent has SIDhistory entries for migrated accounts — audit before applying. For new forests, consider deploying with SID filtering enabled from the start.

---

### F-32 — Defense: Print Spooler PrinterBug mitigation on KINGSLANDING
**Severity:** Defense (blocked ESC8 coercion)

**Description:** The ESC8 attack chain requires coercing the target machine account (`KINGSLANDING$`) to authenticate to the relay host. The most reliable coercion method (PrinterBug / MS-RPRN) was attempted and returned `NO_AUTH_RECEIVED` — KINGSLANDING's Print Spooler service was mitigated against this coercion vector. Without coercion, no authentication arrives at the relay, and no certificate can be issued.

**This control actively blocked forest-root compromise in this engagement.**

**Recommendation:** Maintain this mitigation. Document it as a known compensating control for ESC8. Ensure it is enforced via GPO and survives system restarts and updates. Consider also blocking MS-EFSRPC coercion (PetitPotam) as an additional vector.

---

### F-33 — Defense: AD CS Web Enrollment rejects relayed machine account (EPA / 401)
**Severity:** Defense (blocked ESC8 relay)

**Description:** Even in a theoretical scenario where coercion succeeded, a prior dry-run of the relay against the CA's `/certsrv` endpoint returned HTTP 401 Unauthorized for the relayed `KINGSLANDING$` machine account. This indicates Extended Protection for Authentication (EPA) is enforced on the IIS endpoint — it binds the NTLM authentication to the TLS channel, making channel-detached relay ineffective.

**This control provided a second independent layer of defence against ESC8.**

**Recommendation:** Maintain EPA enforcement on the `/certsrv` IIS application pool. Upgrade to HTTPS-only for the CA enrollment endpoint to prevent HTTP-based relay attacks entirely. Document the configuration in the CA baseline hardening guide.

---

## Domain-fun findings (Phase 4.6)

### F-34 — Defense: Windows policy blocks built-in Administrator RDP via pass-the-hash
**Severity:** Defense (partial — bypassed by F-41)

**Description:** When `xfreerdp /pth` was attempted with the built-in `north\Administrator` NTLM hash, the Windows login screen displayed: *"Account restrictions are preventing this user from signing in."* A GPO restricts interactive RDP logon for the built-in Administrator account, making pass-the-hash to RDP ineffective for that specific account.

**This control worked for its stated scope but was bypassed by using a different account with plaintext credentials (F-41).**

**Recommendation:** Extend the logon restriction to all administrative accounts, not only the built-in Administrator. Enforce the restriction via the `Deny log on through Remote Desktop Services` User Right Assignment in GPO for the `Domain Admins` group (with an exception carved out for a designated break-glass account with HSM-protected credentials).

---

### F-35 — Plaintext credentials in SYSVOL logon script
**Severity:** Critical

**Description:** `\\north.sevenkingdoms.local\SYSVOL\...\scripts\script.ps1` contained a plaintext `net use` command with the credentials `jeor.mormont : _L0ngCl@w_`. SYSVOL is readable by all authenticated domain users (F-15), so any compromised account can read this file. `jeor.mormont` is a local administrator on CASTELBLACK, enabling a third independent compromise path to that host.

**Detection signal:** Event 4663 (Object access auditing) on the SYSVOL file when accessed by a non-DC computer account. Event 4776 (NTLM authentication) for `jeor.mormont` from unexpected hosts after credential exposure.

**Mitigation:** Remove all plaintext credentials from SYSVOL immediately. Audit SYSVOL contents for scripts containing credentials (`findstr /s /i "password net use" \\domain\sysvol\`). Rotate the `jeor.mormont` password. Use LAPS (Local Administrator Password Solution) for local admin credentials rather than shared scripts. For mapped drive or resource access, use Kerberos-authenticated GPO drive mappings rather than `net use` with embedded credentials.

---

### F-36 — PowerShell SecureString ciphertext stored next to its decryption key
**Severity:** High

**Description:** `secret.ps1` in SYSVOL used `ConvertFrom-SecureString -Key` to encrypt a password, then stored both the ciphertext and the key in the same file. Any attacker who can read the file can decrypt the password with three lines of PowerShell. This is not encryption — it is trivially reversible encoding.

**Detection signal:** Audit Event 4663 on the `secret.ps1` file. SIEM pattern: any access to this file from a non-DC, non-admin host.

**Mitigation:** Never store the symmetric key in the same location as the ciphertext it encrypts. Use DPAPI-based secrets (`ConvertFrom-SecureString` without `-Key` / `-SecureKey` — DPAPI binds the secret to the machine or user identity) or a proper secrets manager (Azure Key Vault, CyberArk, HashiCorp Vault). Rotate the `powerkingftw135` credential immediately.

---

### F-37 — Asymmetric defence: RDP restricted for Administrator while WinRM is not
**Severity:** Medium

**Description:** The GPO restricts interactive RDP for the built-in Administrator (F-34), but `evil-winrm` with the same NTLM hash connected successfully and provided a full PowerShell session with `north\administrator` identity. The defense restricts one access vector while leaving an equivalent one open.

**Detection signal:** Event 4624, Logon Type 3, Authentication Package `NTLM`, Process Name `wsmprovhost.exe` for the Administrator account. Any Logon Type 3 for Domain Admins via WinRM from non-management hosts warrants investigation.

**Mitigation:** Apply the same logon restriction to WinRM: `Deny log on through WinRM` (or use the `WinRM Service` GPO to restrict allowed source subnets). Alternatively, if WinRM is required for administration, restrict it to a dedicated Privileged Access Workstation (PAW) subnet and enforce smart-card or certificate-based authentication.

---

### F-38 — Plaintext service password in LSA secrets on CASTELBLACK
**Severity:** Critical

**Description:** `impacket-secretsdump` against CASTELBLACK recovered `sql_svc : YouWillNotKerboroast1ngMeeeeee` in the LSA secrets — the exact password that was uncrackable via Kerberoasting (F-17). The password was stored in LSA secrets because the SQL service was configured with an explicit interactive-logon credential rather than a gMSA. Any DA (or local admin via `secretsdump`) can retrieve LSA secrets.

**Detection signal:** Event 4657 (Registry value modified) or 4663 (Object access) on `HKLM\SECURITY\Policy\Secrets` when LSA secrets are read. Requires enabling SAM/LSAD auditing — not enabled by default. Microsoft Defender for Identity generates a "Suspected DCSync attack" alert for secretsdump.

**Mitigation:** Migrate the SQL service account to gMSA — this eliminates the need to store any password at all on the member server. If a regular account must be used, ensure the service is configured via the Services MMC (which stores the credential in a credential manager entry, not raw LSA secrets) rather than via the Registry.

---

### F-39 — MSCACHEv2 logon cache on CASTELBLACK
**Severity:** High

**Description:** The DCSync of CASTELBLACK's SAM/LSA recovered MSCACHEv2 (DCC2) hashes for `sql_svc` and `robb.stark` — domain accounts that had previously logged on interactively to this member server. DCC2 hashes cannot be used for pass-the-hash but can be cracked offline via hashcat (`-m 2100`). A strong password makes the crack infeasible; a weak one does not.

**Detection signal:** No Windows event fires for cached logon credential extraction. The extraction is indistinguishable from a normal `secretsdump` DA operation (Event 4624 Type 3 for the attacker's authentication to the host). Detection requires endpoint telemetry (EDR/Sysmon) monitoring for LSASS memory access patterns.

**Mitigation:** Reduce the number of cached logons (`CachedLogonsCount = 0` or 1 via GPO → Security Options → `Interactive logon: Number of previous logons to cache`). For highly-privileged accounts, enable the `Protected Users` security group, which prevents credential caching entirely for group members. Enforce strong passwords on accounts that log on to member servers.

---

### F-40 — Local Administrator password mirrors domain Administrator on CASTELBLACK
**Severity:** Medium (informational)

**Description:** The CASTELBLACK SAM dump showed the local `.\Administrator` NTLM hash was identical to the `north\Administrator` domain hash. This means the local admin account provides an alternative path to domain-equivalent access on this host, and a password-spray or pass-the-hash against the local admin account is equivalent to using the domain DA hash.

**Detection signal:** Event 4624, Logon Type 3, Account Domain = `CASTELBLACK` (machine name, not domain name) indicates a local account authentication. Local admin logons from non-management hosts warrant investigation.

**Mitigation:** Deploy **LAPS (Local Administrator Password Solution)** or **Windows LAPS** (built into Windows Server 2022 / Windows 11). LAPS generates a unique, random password for each machine's local Administrator account and stores it in AD, making lateral movement via shared local admin passwords impossible. Also mark the domain Administrator account as `Account is sensitive and cannot be delegated` to prevent its hash from appearing in SAM.

---

### F-41 — RDP succeeds with plaintext SYSVOL-harvested credentials on non-built-in account
**Severity:** Medium

**Description:** While F-34 blocked the built-in Administrator via pass-the-hash, `xfreerdp /u:jeor.mormont /p:_L0ngCl@w_` succeeded — producing a full Windows Server 2019 desktop session. `jeor.mormont` is a local admin on CASTELBLACK but not subject to the built-in Administrator GPO restriction, and the plaintext credential bypasses the pass-the-hash detection layer entirely. This demonstrates that a SYSVOL credential leak (F-35) combined with a scoped GPO (F-34) still results in interactive desktop access.

**Detection signal:** Event 4624, Logon Type 10 (RemoteInteractive) for `jeor.mormont`. Event 1149 in TerminalServices-RemoteConnectionManager. Any Logon Type 10 for domain accounts that are not expected to use RDP should generate an alert.

**Mitigation:** Extend the `Deny log on through Remote Desktop Services` policy to all local-admin-equivalent accounts, not just built-in Administrator. Remove `jeor.mormont`'s local admin rights on CASTELBLACK (they derive from SYSVOL script — once F-35 is remediated, this should also be audited). Enforce the principle of least privilege: local admin rights should be granted only via LAPS and only to break-glass accounts.

---

## Summary table

| FID | Severity | Finding |
|:--|:--|:--|
| F-01 | High | SMBv1 enabled on MEEREEN, BRAAVOS |
| F-02 | High | SMB signing disabled on CASTELBLACK, BRAAVOS |
| F-03 | Medium | SMB null auth accepted on all DCs |
| F-04 | Low | Anonymous LDAP rootDSE disclosure |
| F-05 | Low | Domain SID via SMB RPC |
| F-06 | Medium | Anonymous Kerberos user enumeration |
| F-07 | High | `sql_svc` SPN in both child domains |
| F-08 | Medium | RDP exposed on all hosts |
| F-09 | Medium | WinRM exposed on all hosts |
| F-10 | High | MSSQL reachable from attacker network |
| F-11 | **Critical** | AS-REP roastable accounts (brandon.stark, missandei) |
| F-12 | **Critical** | Weak passwords on AS-REP roastable accounts |
| F-13 | Medium | Cross-forest authentication via bi-directional trust |
| F-14 | High | AD CS CertEnroll share exposed |
| F-15 | Low | SYSVOL/NETLOGON readable by domain users (by-design) |
| F-16 | Medium | No account lockout policy |
| F-17 | **Critical** | Three kerberoastable accounts with SPNs |
| F-18 | **Critical** | Weak password on jon.snow |
| F-19 | Low | AES-only Kerberos (positive control, informational) |
| F-20 | **Critical** | ESC8 — Web Enrollment over HTTP (blocked by F-32/F-33) |
| F-21 | High | Wide enrollment rights on certificate templates |
| F-22 | Medium | Bi-directional trust amplifies blast radius |
| F-23 | **Critical** | Constrained delegation with Protocol Transition on jon.snow |
| F-24 | **Critical** | Delegation target is the DC itself (CIFS/winterfell) |
| F-25 | **Critical** | Domain user is MSSQL sysadmin → xp_cmdshell |
| F-26 | Medium | MSSQL accepts NTLM without signing |
| F-27 | Medium | Cross-forest Kerberos referral without re-auth |
| F-28 | **Critical** | DCSync permitted to Administrator |
| F-29 | **Critical** | krbtgt password never rotated |
| F-30 | High | Trust account secret recoverable via child DCSync |
| F-31 | **Critical** | No SID filtering on parent-child trust |
| F-32 | Defense | Print Spooler mitigation blocked ESC8 coercion |
| F-33 | Defense | AD CS EPA blocked relay |
| F-34 | Defense | GPO blocks built-in Administrator RDP (partial) |
| F-35 | **Critical** | Plaintext credentials in SYSVOL logon script |
| F-36 | High | SecureString key stored with ciphertext in SYSVOL |
| F-37 | Medium | Asymmetric defence: RDP restricted, WinRM not |
| F-38 | **Critical** | Plaintext service password in LSA secrets |
| F-39 | High | MSCACHEv2 logon cache on member server |
| F-40 | Medium | Local admin password mirrors domain admin |
| F-41 | Medium | RDP succeeds with plaintext SYSVOL-harvested creds |
