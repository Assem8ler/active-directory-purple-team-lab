# 🛡️ Active Directory Purple Teaming Lab with Wazuh SIEM

A hands-on Purple Team project simulating real-world Active Directory attacks and developing custom detection rules in Wazuh SIEM, mapped to the MITRE ATT&CK framework.

## 📋 Project Overview

This project demonstrates an end-to-end Purple Team methodology:
1. **Red Team**: Executing realistic AD attacks (Kerberoasting, Pass-the-Hash).
2. **Blue Team**: Ingesting Windows Event Logs & Sysmon into Wazuh SIEM.
3. **Purple Team**: Analyzing attack artifacts and engineering custom detection rules to generate high-fidelity alerts.

## 🏗️ Lab Architecture

- **Domain Controller**: Windows Server 2022 (10.0.2.10)
- **Target Endpoint**: Windows 10 (10.0.2.11)
- **Attacker Machine**: Kali Linux (10.0.2.15, DHCP-assigned from LabNet pool; verify with `ip a` before attacks)
- **SIEM / Detection Engine**: Wazuh Manager on Amazon Linux 2023 (10.0.2.20, Host-Only static 192.168.56.101)

## ⚔️ Attack Scenarios & Detections

### 1. Reconnaissance & Discovery
- **Attack**: Enumerating domain users and groups via `net user /domain`.
- **Detection**: Wazuh built-in Sysmon process-creation telemetry (Event ID 1) capturing `net.exe user /domain` execution. Validation pending — see Validation plan row 6.
- **MITRE ATT&CK**: T1087.002 (Account Discovery: Domain Account)

### 2. Kerberoasting
- **Attack**: Requesting a TGS ticket for a service account (`svc_backup`) using Impacket's GetUserSPNs.py, to capture the hash for offline cracking.
- **Detection**: Custom Wazuh rule analyzing Event ID 4769, specifically looking for `ticketOptions: 0x40810000`.
- **MITRE ATT&CK**: T1558.003 (Steal or Forge Kerberos Tickets: Kerberoasting)

### 3. Credential Dumping
- **Attack**: Extracting local SAM hashes and domain credentials from Windows 10 using Impacket's `secretsdump.py`.
- **Detection**: Windows Event Log monitoring for suspicious remote registry access and credential extraction patterns.
- **MITRE ATT&CK**: T1003.002 (Security Account Manager), T1003.004 (LSA Secrets), T1003.005 (Cached Domain Credentials)

### 4. Pass-the-Hash (PtH)
- **Attack**: Remote execution via `psexec.py` achieving `NT AUTHORITY\SYSTEM` (SID S-1-5-18). The true `-hashes` (PtH) path against the domain-joined member is blocked by UAC Remote Restrictions; the published demonstration used interactive plaintext logon, which still produces the NTLM type-3 logon telemetry the rule detects.
- **Detection**: Custom Wazuh child rule elevating the built-in rule 57602 to a critical level (12) upon detecting NTLM-based remote logons indicative of PtH.
- **MITRE ATT&CK**: T1550.002 (Use Alternate Authentication Material: Pass the Hash)

### 5. SMB Brute-Force (2026-12-08)
- **Attack**: 8 failed SMB logins from Kali (10.0.2.15) with non-existent user `labuser` via `smbclient -L` loop.
- **Event**: Windows 4625 on Server 2022 (agent 004, `WIN-56358KPJQ70`), status `0xc0000064` (no such user), logonType 3 (network), source workstation `KALI`, NTLM.
- **Rule**: 60122 (level 5) — "Logon Failure - Unknown user or bad password".
- **Bonus detection**: admin-share enumeration rule also fired ("Possible suspicious access to Windows admin shares") from the same `smbclient -L` activity — single attack, two detection layers.
- **MITRE ATT&CK**: T1110.001 (Brute Force: Password Guessing) — attack technique; Wazuh rule 60122 reports T1531 (Account Access Removal).

## 🔬 Proof of Execution

### 🔴 Kerberoasting Attack (T1558.003)
**Step 1: Capturing the Kerberos TGS hash**
Tool: GetUserSPNs.py from Impacket. Target: svc_backup service account. Result: Captured $krb5tgs$18 hash for offline cracking.

**Update 2026-12-08**: hash cracked via hashcat `-m 19700` (custom wordlist, 6 entries). Password recovered in <1 second (redacted for security). See Lessons learned for the AES256 nuance.

**Step 2: SIEM Detection — Custom Rule 100012 (Level 10 - High)**
Wazuh detected the ticket request (ticketOptions: 0x40810000) and triggered a high-severity alert with MITRE ATT&CK mapping.

### 🔴 Credential Dumping (T1003.002 / T1003.004 / T1003.005)
Extracting NTLM hashes from Windows 10.
Tool: secretsdump.py from Impacket. Extracted local SAM hashes including the Admin account (SID 1002). The subsequent remote-execution demonstration used interactive plaintext logon (UAC Remote Restrictions), not the extracted hash — see PtH note. Screenshot redacted: plaintext material, DPAPI keys and NL$KM hidden.

### 🔴 Pass-the-Hash Attack (T1550.002)
**Step 1: Remote shell via psexec.py — NT AUTHORITY\SYSTEM**
Tool: psexec.py from Impacket against the Windows 10 member (DESKTOP-GC4JC66). Achieved full SYSTEM shell (SID S-1-5-18). The true `-hashes` (PtH) path is blocked by UAC Remote Restrictions on the domain-joined member, so this demonstration used interactive plaintext logon; it still generates the NTLM type-3 logon telemetry detected by rule 100031.

**Step 2: SIEM Detection — Custom Rule 100031 (Level 12 - Critical)**
Wazuh detected 4 NTLM-based remote logons and triggered a critical-severity alert with MITRE ATT&CK mapping to T1550.002.

### 🔵 SMB Brute-Force (2026-12-08)
**Attack**: 8 failed SMB logins from Kali (10.0.2.15) with non-existent user `labuser` via `smbclient -L` loop.
**SIEM Detection — Rule 60122 (Level 5)**: Wazuh detected multiple failed logon attempts plus suspicious admin-share enumeration from the same source.

## 📜 Custom Detection Rules

### Kerberoasting Detection (`rules/kerberoasting_detection.xml`)
```xml
<group name="sysmon,kerberoasting,attack,windows_security,">
  <rule id="100012" level="10">
    <if_sid>60106</if_sid>
    <field name="win.system.eventID">^4769$</field>
    <field name="win.eventdata.ticketOptions">0x40810000</field>
    <description>Kerberos Service Ticket Requested with RC4 encryption - Possible Kerberoasting Attack</description>
    <mitre>
      <id>T1558.003</id>
    </mitre>
  </rule>
</group>
```

### Pass-the-Hash Detection (`rules/pass_the_hash_detection.xml`)
Child rule of built-in 57602, elevates NTLM-based remote logons to level 12. Full XML in `rules/pass_the_hash_detection.xml`.

## ✅ Validation plan

| # | Test (attack / benign) | Expected alert | Result |
|---|------------------------|----------------|--------|
| 1 | GetUserSPNs.py request TGS for svc_backup | 100012, level 10 | ✅ detected |
| 2 | secretsdump.py against Windows 10 | remote-registry / SAM telemetry (built-in; rule id TBD) | ⚠️ attack executed; alert evidence pending |
| 3 | psexec.py remote SYSTEM shell (NTLM type-3 logon; plaintext demo, see note) | 100031, level 12 | ✅ detected |
| 4 | Benign: normal domain logon (Kerberos AES) from Win10 | 100012 fires (true positive) — weak password | ⚠️ detected (password must be strengthened) |
| 5 | SMB brute-force from Kali (8 attempts) | 60122, level 5 + admin-share rule | ✅ detected |
| 6 | Recon: `net user /domain` from Win10 | Sysmon Event 1 process-create | ⏳ pending |

## 🧠 Lessons learned

- **Kerberoasting fidelity (corrected 2026-12-08)**: rule keys on `ticketOptions: 0x40810000` in Event 4769. **Important**: this flag set is NOT RC4-specific — it also appears on legitimate AES256 (etype 18) TGS requests. The `svc_backup` hash was etype 18 (AES256), yet rule 100012 fired AND the hash cracked via hashcat `-m 19700`. Conclusion: a weak service-account password is exploitable regardless of etype; AES256 only slows cracking, it does not prevent it. The "benign Kerberos AES" test in the Validation plan is therefore NOT a clean negative — it is a true positive that simply needs a stronger password.
- **PtH severity separation**: child rule elevates built-in 57602 to level 12 only on NTLM-based remote logons; normal Kerberos logons stay at base severity.
- **Chain correlation**: the same source IP across 4769 → 4624 (type 3) → 7045 lets you reconstruct the intrusion timeline (Kerberoast → dump → PtH).
- **Lab hygiene**: isolated host-only network; hashes cracked offline only inside the lab; published screenshots redacted (values hidden, output structure preserved).

## 🖼️ Evidence gallery

**Kerberoasting (T1558.003) — attack + custom alert 100012:**
![Kerberoasting attack](screenshots/kerberoasting_attack.png)
![Kerberoasting alert](screenshots/kerberoasting_alert.png)

**Credential dumping (T1003.002 / .004 / .005) — secretsdump output (redacted):**
![Credential dumping](screenshots/credential_dumping.png)

**Pass-the-Hash (T1550.002) — SYSTEM shell + custom alert 100031:**
![PtH attack](screenshots/pth_attack.png)
![PtH alert](screenshots/pth_alert.png)

**SMB Brute-Force (2026-12-08) — rule 60122 + admin-share enumeration:**
![SMB brute-force alert](screenshots/smb_bruteforce_alert.png)

## 🚦 Project status

- [x] Completed: lab deployment; AD attack simulation (Kerberoasting, credential dumping, PtH, SMB brute-force); custom detection rules; MITRE mapping; evidence collection; secret redaction.
- [ ] Pending: recon validation (row 6); credential-dumping alert evidence (row 2). Benign-AES case reclassified as true positive (row 4).

## ⚠️ Disclaimer

All attacks are performed in an isolated, closed VirtualBox host-only network for educational purposes only. Credentials and hashes exist solely inside the lab.

> All hashes, SPNs, and service-account names in this repository belong to an isolated, non-routable lab domain (CYBERLAB.LOCAL) on a private VirtualBox network. No real credentials, domains, or reachable assets are exposed. Published screenshots are redacted: secret values hidden, command/output structure preserved.

## 🔗 Related projects

- [MITRE ATT&CK Detection Coverage](https://github.com/Assem8ler/mitre-attack-detection-coverage)
- [Wazuh SIEM Fundamentals](https://github.com/Assem8ler/wazuh-siem-fundamentals)
