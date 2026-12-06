# SENTINEL-X :: Enterprise OWASP API Security & BOLA/IDOR Threat Hunting Engine

![Security Posture](https://img.shields.io/badge/Security-OWASP%20API%20Top%2010%3A2023-red.svg)
![Compliance](https://img.shields.io/badge/Compliance-RBI%20Cyber%20Security%20Framework-blue.svg)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1190%20%7C%20T1078%20%7C%20T1098-orange.svg)
![Build Status](https://img.shields.io/badge/Tests-All%20Passing-brightgreen.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Author](https://img.shields.io/badge/Author-Mr.%20Girish%20Ramesh%20Kukreja-blueviolet.svg)

**SENTINEL-X** is an enterprise-grade automated API vulnerability auditing and threat hunting engine engineered by **Mr. Girish Ramesh Kukreja** (Cybersecurity Researcher). Specifically tailored for BFSI, banking gateways, and high-concurrency microservices, SENTINEL-X systematically analyzes REST/GraphQL endpoints against the **OWASP API Security Top 10 (2023)** standard, with deep specialization in **Broken Object Level Authorization (BOLA / IDOR)** and **Token/Cryptographic Tampering**.

---

## 📸 Live Operational Terminal Execution

All captures below represent real-time CLI runtime execution of SENTINEL-X across simulated banking microservices.

### 1. Platform Initialization & OWASP Engine Overview
[![Platform Initialization & OWASP Engine Overview](https://airtap.ai/files/blob_g4ydqDQnian1CG62Y71a4toIgMlF/screenshot_1_cli_overview.png)](https://github.com/kukrejaagirish/sentinel-x-api-defense#1-platform-initialization--owasp-engine-overview)

### 2. Module 1: Broken Object Level Authorization (BOLA/IDOR) Hunter
[![Module 1: BOLA / IDOR Detection](https://airtap.ai/files/blob_QGVFc9QtebnkLAWpvrKrjXUxpGxl/screenshot_2_bola_hunter.png)](https://github.com/kukrejaagirish/sentinel-x-api-defense#2-module-1-broken-object-level-authorization-bolaidor-hunter)

### 3. Modules 2 & 3: JWT Tampering & Mass Assignment Privilege Escalation
[![Modules 2 & 3: JWT Tampering & Mass Assignment](https://airtap.ai/files/blob_MPYcFgXXyljGNIx6HOu2DI6DHuJN/screenshot_3_jwt_tampering.png)](https://github.com/kukrejaagirish/sentinel-x-api-defense#3-modules-2--3-jwt-tampering--mass-assignment-privilege-escalation)

### 4. Module 4 & 5: Unified BFSI Threat Scorecard & RBI CSF Posture
[![Unified BFSI Threat Scorecard & RBI CSF Posture](https://airtap.ai/files/blob_DbaPmD6218O4Imvdm6Ki1HHtOttb/screenshot_4_executive_scorecard.png)](https://github.com/kukrejaagirish/sentinel-x-api-defense#4-module-4--5-unified-bfsi-threat-scorecard--rbi-csf-posture)

---

## 🛡️ Core Security Capabilities

| Module | OWASP API 2023 Category | Threat Vector Analyzed | MITRE ATT&CK |
|---|---|---|---|
| **BOLAHunter** | API1:2023 (BOLA / IDOR) | Multi-tenant boundary violation, cross-tenant object mutation | **T1190** |
| **JWTSentinel** | API2:2023 (Broken Auth) | RFC 7519 `alg:none` forgery, HMAC weak key dictionary attack | **T1078** |
| **BFLAAuditor** | API3:2023 & API5:2023 | Mass assignment on privileged entity properties (`is_admin`, `balance`) | **T1098** |
| **RateLimitSentinel** | API4:2023 (Resource Consumption) | Unthrottled OTP verification, absence of distributed rate limiting | **T1499** |
| **ThreatScorecard** | Compliance & Governance | RBI Cyber Security Framework (CSF) risk scoring & remediation | **Governance** |

---

## 🚀 Quickstart & Verification

```bash
# Clone the repository
git clone https://github.com/kukrejaagirish/sentinel-x-api-defense.git
cd sentinel-x-api-defense

# Run the live threat hunting demonstration
python3 -m sentinel_x.cli

# Execute the unit test suite
python3 -m unittest tests/test_sentinel_x.py
```

---

## 👨‍💻 Author & Research Attribution
- **Researcher**: Mr. Girish Ramesh Kukreja
- **Role**: Cybersecurity Researcher
- **Contact**: [kukrejaagirish@gmail.com](mailto:kukrejaagirish@gmail.com)
- **LinkedIn**: [Girish Ramesh Kukreja](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)
- **GitHub**: [@kukrejaagirish](https://github.com/kukrejaagirish)
