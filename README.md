# Cybersecurity Network & AI-Based IDS Project

## Project Overview

This project implements an enterprise-grade, multi-zone network topology in **Cisco Packet Tracer** secured with layered defenses—spanning dynamic routing authentication, site-to-site IPsec VPN, Zone-Based Policy Firewall (ZPF), stateless ACLs, a Cisco ASA firewall with DMZ/NAT, RADIUS AAA, centralized NTP/Syslog, and Layer 2 switch security—integrated with an automated Python Syslog collector and AI-based Intrusion Detection System (IDS).

### Core Objectives

 1. **Part 1:** Configure IPv4 addressing on all devices.

 2. **Part 2:** Perform basic configuration and enable SSH on `R2`.

 3. **Part 3:** Configure OSPF routing (`Process ID 10`, `Area 0`) and default route propagation.

 4. **Part 4:** Configure OSPF routing protocol authentication using `HMAC-SHA-256`.

 5. **Part 5:** Configure a Site-to-Site IPsec VPN between `R1` and `R2`.

 6. **Part 6:** Configure a Zone-Based Policy Firewall (ZPF) on `R2`.

 7. **Part 7:** Configure a stateless firewall on `R1` using a named extended ACL (`BLOCK_TRAFFIC`).

 8. **Part 8:** Configure Cisco ASA (`MIU-ASA`) basic settings, PAT, MPF, DHCP, AAA, SSH, DMZ, Static NAT, and ACLs via CLI.

 9. **Part 9:** Configure server-based AAA authentication using RADIUS with local fallback.

10. **Part 10:** Configure network services (FTP, Email, Web, DNS).

11. **Part 11:** Configure NTP synchronization and centralized Syslog logging.

12. **Part 12:** Configure Layer 2 Switch Security (`VLAN 888`, Port Security, BPDU Guard).

13. **Part 13:** Implement automated Syslog collection using Python.

14. **Part 14:** Prepare and document the IDS dataset.

15. **Part 15:** Develop and evaluate an AI-based detection model.

16. **Part 16:** Implement real-time intrusion detection and alerting.

17. **Part 17:** Test and evaluate the complete network and IDS solution.

18. **Part 18:** Complete project documentation and handover.

## Addressing Table

> **DNS Note:** Use `209.165.201.2` as the DNS server on all clients and servers requiring DNS resolution, unless otherwise specified.
>
> **Topology Note:** The `Rogue PC` (`192.168.10.13/24`) is used solely for the controlled Port Security test. The `Rogue Switch` is used only to transmit BPDUs during the BPDU Guard test on `SW2` and requires no management IP.

| Device | Interface | IP Address / Prefix | Default Gateway | 
| ----- | ----- | ----- | ----- | 
| **R1** | `S0/1/0` | `10.1.1.1/30` | N/A | 
| **R1** | `G0/0/1` | `192.168.10.1/24` | N/A | 
| **ISP** | `S0/1/0` | `10.1.1.2/30` | N/A | 
| **ISP** | `S0/1/1` | `10.2.2.2/30` | N/A | 
| **ISP** | `G0/0/0` | `209.165.200.225/29` | N/A | 
| **ISP** | `G0/0/1` | `209.165.201.1/29` | N/A | 
| **R2** | `S0/1/1` | `10.2.2.1/30` | N/A | 
| **R2** | `G0/0/0` | `192.168.20.1/24` | N/A | 
| **R2** | `G0/0/1` | `192.168.30.1/24` | N/A | 
| **MIU-ASA** | `G1/1` (OUTSIDE) | `209.165.200.226/29` | N/A | 
| **MIU-ASA** | `G1/2` (INSIDE) | `192.168.50.1/24` | N/A | 
| **MIU-ASA** | `G1/3` (DMZ) | `192.168.40.1/24` | N/A | 
| **SW1** | `VLAN 1` | `192.168.10.2/24` | `192.168.10.1` | 
| **SW2** | `VLAN 1` | `192.168.20.2/24` | `192.168.20.1` | 
| **Syslog-NTP-AAA Server** | `NIC` | `192.168.10.20/24` | `192.168.10.1` | 
| **PC 1** | `NIC` | `192.168.10.10/24` | `192.168.10.1` | 
| **PC 2** | `NIC` | `192.168.10.11/24` | `192.168.10.1` | 
| **PC 3** | `NIC` | `192.168.10.12/24` | `192.168.10.1` | 
| **Rogue PC** | `NIC` | `192.168.10.13/24` | `192.168.10.1` | 
| **PC 4** | `NIC` | `192.168.20.20/24` | `192.168.20.1` | 
| **PC 5** | `NIC` | `192.168.20.10/24` | `192.168.20.1` | 
| **Guest PC** | `NIC` | `192.168.30.20/24` | `192.168.30.1` | 
| **DMZ_2_Server** | `NIC` | `192.168.40.10/24` | `192.168.40.1` | 
| **PC-B** | `NIC` | `192.168.50.10/24` | `192.168.50.1` | 
| **DNS-Server** | `NIC` | `209.165.201.2/29` | `209.165.201.1` | 
| **Miu.edu.eg (Web)** | `NIC` | `209.165.201.3/29` | `209.165.201.1` | 
| **FTP & Email Servers** | `NIC` | `209.165.201.4/29` | `209.165.201.1` | 

## Configuration Summary

### Routing & Authentication (Parts 2–4)

* **R2 Basic & SSH:** Hostname `R2`, console password `MIUpa55`, enable secret `class`, domain `miu.com`, RSA modulus `1024`, local user `admin2` / `admin2pa55`, VTY lines restricted to SSH using local authentication.

* **OSPF:** Process ID `10`, Area `0` across `R1`, `ISP`, and `R2`. `ISP` advertises a directly attached default route via `default-information originate`.

* **OSPF Authentication:** Key chain `MIU_SEC` (key `10`, key-string `MIU_AI_24`, algorithm `HMAC-SHA-256`) applied on serial links (`R1 S0/1/0 ↔ ISP S0/1/0` and `ISP S0/1/1 ↔ R2 S0/1/1`).

### Site-to-Site IPsec VPN (Part 5)

* **License:** `securityk9` enabled on `R1` and `R2`.

* **Phase 1 (ISAKMP Policy 20):** `AES-256`, `SHA-1`, `pre-share`, `DH Group 5`, lifetime `86400s`, key `VPN_miupa55`.

* **Phase 2 (IPsec):** Transform set `VPN-SET` (`esp-aes`, `esp-sha-hmac`), crypto map `VPN-MAP` seq `10` (`ipsec-isakmp`) applied to `R1 S0/1/0` (peer `10.2.2.1`) and `R2 S0/1/1` (peer `10.1.1.1`).

* **Interesting Traffic (`ACL 110`):** Encrypts traffic between `192.168.10.0/24` and `192.168.20.0/24` only.

### Firewalls & Perimeter Security (Parts 6–8)

* **R2 ZPF:**

  * Zones: `INSIDE` (`G0/0/0`), `GUEST` (`G0/0/1`), `OUTSIDE` (`S0/1/1`).

  * `INSIDE → OUTSIDE`: Class `INSIDE-PROTOCOLS` (`tcp`, `udp`, `icmp`), Policy `INSIDE-TO-OUTSIDE-PM`, Zone-pair `INSIDE-TO-OUTSIDE-ZP`.

  * `GUEST → OUTSIDE`: Class `GUEST-PROTOCOLS` (`http`, `https`, `dns`), Policy `GUEST-TO-OUTSIDE-PM`, Zone-pair `GUEST-TO-OUTSIDE-ZP`.

  * `OUTSIDE → INSIDE`: ACL `REMOTE-TRAFFIC` (`192.168.10.0/24 → 192.168.20.0/24`), Class `OUTSIDE-TRAFFIC` (`match-all`), Policy `OUTSIDE-TO-INSIDE-PM`, Zone-pair `OUTSIDE-TO-INSIDE-ZP`.

* **R1 Stateless ACL (`BLOCK_TRAFFIC`):** Extended named ACL applied inbound on `G0/0/1` to:

  1. Deny `PC 1` HTTP & HTTPS to `Miu.edu.eg` (`209.165.201.3`).

  2. Deny `PC 2` FTP (`port 21`) to FTP Server (`209.165.201.4`).

  3. Deny `PC 3` ICMP to `Miu.edu.eg` and FTP Server.

  4. Permit all remaining traffic.

* **MIU-ASA (`miu.com`):**

  * Interfaces: `G1/1` (`OUTSIDE`, security `0`), `G1/2` (`INSIDE`, security `100`), `G1/3` (`DMZ`, security `60`).

  * Routing & NAT: Default route via `209.165.200.225`; dynamic PAT object `INSIDE-NET`; static NAT object `DMZ-SERVER` (`192.168.40.10 ↔ 209.165.200.227`).

  * MPF: Added `inspect icmp` to `global_policy` (`inspection_default`).

  * DHCP: Pool `192.168.50.5–192.168.50.100`, DNS `209.165.201.2` on `INSIDE`.

  * SSH & AAA: Local user `admin` / `miu_admin`, RSA `2048`-bit, timeout `10` min, permitted from `192.168.50.0/24` (`INSIDE`) and `192.168.10.10` (`OUTSIDE`).

  * DMZ ACL (`OUTSIDE-DMZ`): Permits TCP port `80` and ICMP from `any` to `192.168.40.10`, applied inbound on `OUTSIDE`.

### AAA, Network Services, Logging & L2 Security (Parts 9–12)

* **RADIUS AAA (Part 9):** `R1` authenticates console logins via `Syslog-NTP-AAA Server` (`192.168.10.20`, secret `radiuspa55`, user `miu-admin` / `miu12345`) with local fallback (`Admin1` / `admin1pa55`).

* **Servers (Part 10):**

  * **FTP (`209.165.201.4`):** User `CS_25` / `miu123`.

  * **Email (`209.165.201.4`):** Domain `email.miu.edu.eg`; SMTP/POP3 enabled; users `user1` / `cs1` and `user2` / `cs2`.

  * **Web (`209.165.201.3`):** Hosts `miu.edu.eg` homepage with MIU logo.

  * **DNS (`209.165.201.2`):** Resolves `miu.edu.eg → 209.165.201.3` and `email.miu.edu.eg → 209.165.201.4`.

* **NTP & Syslog (Part 11):** `R1`, `SW1`, and `SW2` sync time and send timestamped Syslog messages to `192.168.10.20`.

* **Switch Security (Part 12):** Unused ports on `SW1` and `SW2` moved to `VLAN 888` (`BlackHole`) and shut down. Active access ports configured with Port Security (`max 1` MAC, sticky learning). *(Add exact violation mode and BPDU Guard test results here.)*

## Automated Syslog & AI-Based IDS (Parts 13–18)

> **To Be Documented:** Add your Python Syslog collector script path, dataset schema, AI model metrics, real-time alerting setup, end-to-end test results, and handover checklist.

* **Part 13 — Python Syslog Collector:** `[Add script name, dependencies, and run command]`

* **Part 14 — IDS Dataset:** `[Add dataset source, features, and class labels]`

* **Part 15 — AI Detection Model:** `[Add model architecture, accuracy, precision, recall, F1]`

* **Part 16 — Real-Time Detection & Alerting:** `[Add pipeline & alerting mechanism]`

* **Part 17 — End-to-End Evaluation:** `[Add test summary and screenshots]`

* **Part 18 — Documentation & Handover:** `[Add final submission checklist]`
