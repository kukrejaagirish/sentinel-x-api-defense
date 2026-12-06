"""
SENTINEL-X BFSI Threat Scorecard & Compliance Matrix
Author: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
"""
from typing import Dict, List, Any

class ThreatScorecard:
    def __init__(self, findings: List[Dict[str, Any]]):
        self.findings = findings

    def generate_report(self) -> Dict[str, Any]:
        crit = sum(1 for f in self.findings if f.get("severity") == "CRITICAL")
        high = sum(1 for f in self.findings if f.get("severity") == "HIGH")
        med = sum(1 for f in self.findings if f.get("severity") == "MEDIUM")
        score = max(0, 100 - (crit * 25 + high * 15 + med * 5))
        return {
            "author": "Mr. Girish Ramesh Kukreja",
            "role": "Cybersecurity Researcher",
            "api_health_score": score,
            "threat_posture": "CRITICAL BREACH HAZARD / ACTION REQUIRED" if score < 60 else "DEFENDED",
            "critical_vulnerabilities": crit,
            "high_vulnerabilities": high,
            "medium_vulnerabilities": med,
            "rbi_csf_compliance_status": "NON-COMPLIANT (Immediate Remediations Mandatory)" if crit > 0 else "COMPLIANT",
            "mitre_att_ck_vectors": [
                "T1190 - Exploit Public-Facing Application",
                "T1078 - Valid Accounts (Session/Token Hijacking)",
                "T1098 - Account Manipulation (Privilege Escalation)",
                "T1499 - Endpoint Denial of Service"
            ]
        }
