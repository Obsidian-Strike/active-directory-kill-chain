# Disclaimer, Authorization & Scope

Read this before using anything in this repository.

---

## Authorization

This work is an **authorized academic penetration test**, conducted as a graduation thesis project under university supervision. It was performed against a **lab environment that the author built and owned** — no third party's systems, data, or networks were involved at any point.

There is no victim. There is no target organization. The "attacker" and the "target" were the same person's isolated virtual machines.

---

## The target: GOAD

The target is **[GOAD — Game of Active Directory](https://github.com/Orange-Cyberdefense/GOAD)**, an open-source, **deliberately vulnerable** Active Directory lab published by Orange Cyberdefense specifically for security training and research. Its misconfigurations are intentional and its default credentials are public in the GOAD project itself.

Every password, hash, ticket, and dumped secret shown in this repository is a **GOAD default lab value**. None of it corresponds to any real account, person, or system. Publishing them here exposes nothing that is not already public in the GOAD source.

---

## Isolation

| Control | Detail |
|:--|:--|
| Network | VirtualBox **host-only** adapter, `192.168.56.0/24` |
| Egress | **None.** No NAT, no bridge, no route to any external network |
| Hosts | 5 GOAD VMs + 1 Kali attacker VM, all on the author's single workstation |
| Duration | 2026-06-27 → 2026-06-28 |
| Blast radius | Zero outside the host-only subnet |

The addresses `192.168.56.x` are [RFC 1918](https://datatracker.ietf.org/doc/html/rfc1918) private space, assigned by VirtualBox to the isolated lab. They are not routable and correspond to nothing on the public internet.

---

## Purpose

This repository exists to demonstrate and teach **Active Directory attack paths and — equally — their defenses**. Every offensive technique documented here is:

- **publicly known** and documented in the security literature (impacket, BloodHound, Certipy, the ADsecurity/Mayfly/HackTricks corpus);
- paired with its **detection signal** (Windows Security event IDs) and a concrete **mitigation** in each phase manifest;
- presented alongside an honest record of the controls that **stopped** the attack.

The intended audience is defenders, students, and blue teams who need to understand how these chains work in order to break them.

---

## Not for unauthorized use

The techniques and scripts here are provided **for education and authorized testing only**. Running them against any system you do not own or lack **explicit written authorization** to test is illegal in most jurisdictions (e.g. the Computer Fraud and Abuse Act, the UK Computer Misuse Act, and equivalents worldwide) and unethical regardless of jurisdiction.

The helper scripts in `_helpers/` are thin convenience wrappers around standard, publicly-available tools. They contain no novel exploit, no weaponized payload, and no capability beyond what the underlying public tools already provide. They are hard-coded to the GOAD lab's addresses and names.

By using anything in this repository you accept sole responsibility for your own actions. The author and the university accept **no liability** for misuse.

---

## No warranty

This material is provided "as is," without warranty of any kind. It documents one engagement against one version of one lab; commands and tool behavior change over time.

---

## Responsible framing for readers

If you are here to **learn to defend** Active Directory: start with [`FINDINGS.md`](FINDINGS.md) and read each finding's mitigation, then read [FINAL_REPORT §6 (what stopped us)](GOAD-DOC/FINAL_REPORT.md#6-what-stopped-us--defensive-controls-observed) and [§8 (recommendations)](GOAD-DOC/FINAL_REPORT.md#8-recommendations-mapped-1-to-1-from-findings). The whole point of mapping the attack is to close it.
