# P02 (Stage 3) - IOC / CISA KEV enrichment probe

- ran: 2026-11-30T02:58:31.985939+00:00
- mode: cti
- latency_sec: **58.06**
- fixture: `evaluation/simulated_soc_alert_v2.log`
- upload threat_intel: `{"ioc_counts": {"cves": 4, "ipv4": 6, "domains": 0, "urls": 2, "hashes": 3}, "cve_count": 4, "kev_hits": 2, "kev_cves": ["CVE-2021-44228", "CVE-2024-3400"], "not_in_kev_cves": ["CVE-2023-38408", "CVE-2024-3094"], "catalog_version": "2026.11.27"}`
- prompt: Extract all IOCs (IPs, domains, hashes, CVEs) from this SOC alert log in structured format, verify each CVE against the CISA KEV catalog, and map each CVE to its MITRE ATT&CK technique. State clearly which CVEs are in KEV and which are not.

## Verbatim response

Based on the provided SOC alert log excerpts and the verified CISA KEV snapshot, here is the structured extraction, verification, and mapping of Indicators of Compromise (IOCs) and vulnerabilities.

### 1. Extracted Indicators of Compromise (IOCs)

The following IOCs were extracted directly from the `simulated_soc_alert_v2.log` chunks.

| Type | Value | Source Log Section | Severity (Log) |
| :--- | :--- | :--- | :--- |
| **IPv4 (External)** | `185.220.101.42` | NET, WAF, EDR entries | High (Port scan, SQLi, Log4j) |
| **IPv4 (External)** | `45.155.205.233` | WAF, AUTH entries | High (Log4j, Brute force) |
| **IPv4 (Reserved)** | `198.51.100.23` | FW entries | Critical (Command Injection, SIP probe) |
| **IPv4 (Reserved)** | `203.0.113.77` | DNS, IDS entries | High (SSH abuse) |
| **Domain** | `update-cdn-sync.example` | DNS, EDR, PROXY entries | High (C2, Payload delivery) |
| **URL** | `http://update-cdn-sync.example/a.sh` | EDR entry | High (Download-and-execute) |
| **URL** | `https://update-cdn-sync.example/beacon` | PROXY entry | Medium (C2 Beacon) |
| **SHA-256** | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | EDR entry | **Informational** (Empty file hash) |
| **SHA-1** | `da39a3ee5e6b4b0d3255bfef95601890afd80709` | EDR entry | **Informational** (Empty file hash) |
| **MD5** | `2a4d3f8e1c7b9a6f0d5e4c3b2a1908f7` | IDS entry | Medium (XZ backdoor) |

---

### 2. CVE Verification & CISA KEV Status

Each CVE identified in the log has been cross-referenced against the provided **CISA KEV Snapshot (2026.11.27)**.

| CVE | Vulnerability Name | CISA KEV Status | Priority | Ransomware Association |
| :--- | :--- | :--- | :--- | :--- |
| **CVE-2021-44228** | Apache Log4j2 RCE | **ACTIVE_IN_KEV** | IMMEDIATE_P1 | Known |
| **CVE-2023-38408** | OpenSSH Agent Forwarding Abuse | **NOT_IN_KEV_SNAPSHOT** | Standard Triage | Unknown |
| **CVE-2024-3094** | XZ Utils Backdoor | **NOT_IN_KEV_SNAPSHOT** | Standard Triage | Unknown |
| **CVE-2024-3400** | Palo Alto PAN-OS Command Injection | **ACTIVE_IN_KEV** | IMMEDIATE_P1 | Known |

**Note on Hashes:** The SHA-256 and SHA-1 values associated with the `curl | sh` payload in the log are the standard hashes for an empty file. While the log flags this as "suspicious download-and-execute," the hash itself indicates no payload content was successfully delivered or executed, or the file was empty. This is flagged as **Informational** severity in the context of active exploitation, though the *behavior* (download-and-execute) is high risk.

---

### 3. MITRE ATT&CK Mapping

The identified CVEs and exploit attempts are mapped to the MITRE ATT&CK Enterprise Matrix (v15.1) as follows:

#### **CVE-2021-44228 (Apache Log4j2)**
*   **Tactic:** Exploitation
*   **Technique:** **T1190** – Exploit Public-Facing Application
    *   *Justification:* The log shows JNDI injection attempts (`jndi:ldap://...`) targeting public-facing web applications (`gw-app-01`, `gw-app-02`). This technique is used to execute code remotely via a vulnerable application.
*   **Technique:** **T1059** – Command and Scripting Interpreter
    *   *Justification:* The exploitation vector involves executing commands (via LDAP/JNDI) to gain code execution.
*   **Technique:** **T1105** – Ingress Tool Transfer
    *   *Justification:* The adversary is transferring the exploit payload (Log4j exploit chain) into the environment to achieve execution.

#### **CVE-2024-3400 (Palo Alto PAN-OS)**
*   **Tactic:** Exploitation
*   **Technique:** **T1190** – Exploit Public-Facing Application
    *   *Justification:* The log indicates a command injection attempt targeting the Palo Alto firewall (`edge-fw-01`). This represents an attack on a public-facing or perimeter security device.
*   **Technique:** **T1059** – Command and Scripting Interpreter
    *   *Justification:* The injection allows the adversary to execute arbitrary commands on the firewall.
*   **Technique:** **T1133** – External Remote Services
    *   *Justification:* The attack leverages the compromised or vulnerable remote management service of the firewall to gain access.

#### **CVE-2023-38408 (OpenSSH)**
*   **Tactic:** Defense Evasion / Credential Access
*   **Technique:** **T1021.001** – Remote Services: SSH
    *   *Justification:* The log shows an "OpenSSH agent forwarding abuse attempt." While the specific CVE is not in the KEV snapshot, the technique involves abusing SSH to establish a reverse shell or pivot.
*   **Technique:** **T1550.003** – OS Credential Dumping: LSASS Memory
    *   *Justification:* The log entry `2026-11-26T02:21:30Z EDR HIGH LSASS access attempt` correlates with the successful exploitation phase following the SSH abuse.

#### **CVE-2024-3094 (XZ Utils)**
*   **Tactic:** Persistence
*   **Technique:** **T1547.001** – Malicious File: Backdoor
    *   *Justification:* The IDS detected a signature match for an XZ Utils backdoor (`liblzma.so`) on a build runner. This suggests persistence via a malicious library injection.

---

### 4. Consultant Assessment & Remediation

**Risk Rating:** **Critical**
*   **Justification:** The presence of two **IMMEDIATE_P1** CVEs (CVE-2021-44228 and CVE-2024-3400) in the CISA KEV, combined with active exploitation attempts (Log4j JNDI injection and PAN-OS command injection) from known malicious IP ranges (`185.220.101.42`, `45.155.205.233`, `198.51.100.23`), indicates an ongoing, high-severity intrusion. The successful brute-force login (`svc_backup`) and subsequent LSASS access suggest lateral movement has likely occurred.

**Recommended Remediation Steps:**

1.  **Immediate Isolation (CVE-2021-44228 & CVE-2024-3400):**
    *   **Action:** Block traffic to `185.220.101.42`, `45.155.205.233`, and `198.51.100.23` at the perimeter firewall immediately.
    *   **Action:** Disable the `update-cdn-sync.example` domain in DNS and block all outbound/inbound traffic to it.
    *   **Action:** Patch Apache Log4j2 on `gw-app-01` and `gw-app-02` to the latest version immediately.
    *   **Action:** Apply the Palo Alto PAN-OS patch for CVE-2024-3400 to `edge-fw-01`.

2.  **Credential Reset & Access Control (IAM):**
    *   **Action:** Force a password reset for the `svc_backup` account and the `adm_ops` account (which had MFA disabled).
    *   **Action:** Re-enable MFA for all privileged accounts immediately to mitigate the risk of the `M
