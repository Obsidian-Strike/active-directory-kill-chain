# Methodology

This document describes the structured approach used throughout the engagement and the technical pipeline used to capture, process, and verify all evidence.

---

## 1. Framework mapping

The engagement followed **PTES (Penetration Testing Execution Standard)** phases mapped to **MITRE ATT&CK** tactics. Each phase produced a `MANIFEST.md` inside `GOAD-DOC/<phase>/` listing every step, the tool or command used, the result, and the detection signal + mitigation entry from FINDINGS.md.

| PTES phase | MITRE ATT&CK tactic(s) | Repo section |
|:--|:--|:--|
| Intelligence Gathering | Reconnaissance (TA0043) | `4.1_recon-enumeration/` |
| Vulnerability Analysis | Discovery (TA0007) | `4.1_recon-enumeration/` |
| Exploitation | Initial Access (TA0001) | `4.2_initial-access/` |
| Post-Exploitation — privilege escalation | Privilege Escalation (TA0004), Credential Access (TA0006) | `4.3_privilege-escalation/` |
| Post-Exploitation — lateral movement | Lateral Movement (TA0008), Execution (TA0002) | `4.4_lateral-movement/` |
| Post-Exploitation — persistence & impact | Persistence (TA0003), Credential Access (TA0006) | `4.5_domain-dominance/` |
| Post-Exploitation — discovery | Discovery (TA0007), Collection (TA0009) | `4.6_domain-fun/` |
| Reporting | — | `FINAL_REPORT.md`, `FINDINGS.md` |

Phase 4.7 (committee demonstrations) does not map cleanly to a single PTES phase — it is a structured capability-demonstration exercise requested by the principal investigator to make the concrete impact of DA access visible and verifiable.

---

## 2. Rules of engagement

- **Scope**: `192.168.56.0/24` — the VirtualBox host-only network. All 5 GOAD VMs plus the Kali workstation. Nothing outside this subnet.
- **Egress**: none. The host-only adapter has no NAT, no bridge, and no route to any external network. All traffic was contained to the single physical workstation.
- **Destructive actions**: prohibited. All demonstration steps in phase 4.7 were either read-only or explicitly reversed (backdoor DA account added then removed; persistence task created then deleted; calling-card files written then left in place as evidence — non-destructive).
- **Evidence integrity**: re-record on error, never edit logs or images after capture. Every `_loot/` file is the raw output of the tool; every image is a still extracted from the recording.

---

## 3. Evidence pipeline

### 3.1 Recording setup

| Component | Value |
|:--|:--|
| Display server | KDE Plasma 6 on Wayland |
| Screen recorder | `gpu-screen-recorder` (built from source, ffmpeg 8.1 backend) |
| Codec / bitrate | HEVC (`hevc_vaapi`), CBR 40 Mbps |
| Frame rate | 30 fps |
| Resolution | 1920×1080 (eDP-1) |
| Konsole profile | `GOAD-REC` — Kali-Dark-Solid colour scheme, Monospace Bold 18 pt, tab bar visible |
| Cursor | included (`-cursor yes`) |

Why `gpu-screen-recorder` rather than ffmpeg `kmsgrab`: KDE Plasma 6 with KWin's AR30 primary plane blocks `kmsgrab` from reading the scanout buffer. `gpu-screen-recorder` uses a `cap_sys_admin` helper (`gsr-kms-server`) that reads the buffer directly at the KMS level, bypassing this restriction.

### 3.2 Cinematic typewriter (`_typewriter.py`)

To avoid shell-tokenisation eating quotes and special characters in attack commands, every command was passed through a typewriter script:

1. The full command is written to `/tmp/goad_rec_cmd` (bypasses argv quoting entirely).
2. The typewriter waits for `/tmp/goad_rec_go` (so the screen recorder is armed before any typing begins).
3. Characters are typed one-by-one at 70–160 ms intervals (25–50 ms for very long commands), with extra delay after spaces to match natural human cadence.
4. After execution, the script holds for 4 seconds (so the final output is visible in the recording), then signals `/tmp/goad_rec_done`.

### 3.3 Adaptive font size (`_record.sh`)

Long tool output (e.g., LDAP dumps, DCSync output) would overflow the konsole width at 18 pt. The orchestrator script:

1. Reads the captured reference log for the command.
2. Measures the longest output line, **excluding** the metadata header line (which contains the command string and can itself be very long).
3. Caps the measurement at 260 columns to prevent a single opaque blob (AS-REP hash, base64 cert) from dragging the font down unnecessarily.
4. Defaults to 18 pt; only shrinks (minimum 9 pt) when the data genuinely needs it.

### 3.4 Still image extraction

Screenshots are not taken with a screenshotting tool — they are extracted from the recording itself:

- `IMG_*a.png` — extracted a few seconds before the recording ends (shows the command output in context).
- `IMG_*b.png` — extracted at the final konsole frame (`duration − 0.5 s`).

This prevents KDE focus drift from misframing a screenshot taken while switching windows. The −0.5 s trim also ensures no recording leaks the desktop behind the closed konsole window.

### 3.5 Naming convention

```
VID_<phase>_<NN>_<slug>.mp4      screen recording
IMG_<phase>_<NN>_<slug>a.png     still — mid-output
IMG_<phase>_<NN>_<slug>b.png     still — final frame
LOG_<phase>_<NN>_<slug>.txt      raw command log (reference input for typewriter + font)
```

`<phase>` is the two-digit section (e.g. `4.1`). `<NN>` is a gap-free two-digit counter per phase. `<slug>` is a short kebab-case description of the step.

### 3.6 Re-record policy

Every error resulted in a re-record from scratch — no partial edits, no spliced footage. The canonical set of recordings listed in `FINAL_REPORT.md §9` represents the final, error-free state. A full audit log of what was re-recorded and why is preserved in [FINAL_REPORT §9](GOAD-DOC/FINAL_REPORT.md#9-evidence-collection-methodology-the-recording-pipeline).

---

## 4. One-time environment setup

The following changes to the Kali workstation were made before the engagement began and are noted here so they can be reproduced or understood:

| Change | Reason |
|:--|:--|
| `setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap` | Allows `nmap` ARP discovery without `sudo`, preventing a password prompt mid-recording |
| KDE Display → eDP-1 → Color Quality = 8 bit | Attempted to unblock `kmsgrab` (did not succeed; `gpu-screen-recorder` bypassed via KMS) |
| `/etc/sudoers.d/goad-esc8` NOPASSWD for the ESC8 helper | Prevents a `sudo` password prompt inside the cinematic recording for the ESC8 chain test |
| GOAD VMs suspended before hashcat AES-TGS crack | The 5 VMs consumed the PoCL 2 GB allocatable budget needed for hashcat GPU acceleration |

---

## 5. Loot and artefact integrity

Every artefact under `_loot/` is the direct, unmodified output of the tool that produced it. No post-processing was applied beyond:

- Renaming to match the `LOG_*` convention.
- Copying into the phase `_loot/` directory.

The GOAD-DOC source tree was copied from the workstation to this repository with `rsync --exclude='videos/'`. The `/home/kali` path prefix (the operator's home directory) was sanitised to `kali` across all files before publication to avoid leaking the real workstation username.

---

## 6. What is not in this repository

| Excluded | Reason |
|:--|:--|
| Screen recordings (61 × `.mp4`, ~7 GB) | Impractical for GitHub (>100 MB per file limit); retained offline for the thesis committee |
| `_raw.log` files | May contain unsanitised path references; blocked by `.gitignore` |
| `.ccache` / `.kirbi` files | Kerberos credential material; blocked by `.gitignore` even though GOAD values are public, as a blanket safety measure |
| Real operator username | Sanitised to `kali` throughout |
