"""
SENTINEL-X Mass Assignment & Broken Function Level Authorization Auditor
OWASP API3:2023 & API5:2023 & MITRE ATT&CK T1098
Author: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
"""
from typing import Dict, List, Any

class BFLAAuditor:
    PRIVILEGED_FIELDS = ["is_admin", "role", "permissions", "balance", "credit_limit"]

    def __init__(self):
        self.findings: List[Dict[str, Any]] = []

    def audit_mass_assignment(self, endpoint: str, submitted: Dict[str, Any], persisted: Dict[str, Any]) -> Dict[str, Any]:
        exploited = [k for k in self.PRIVILEGED_FIELDS if k in submitted and k in persisted and submitted[k] == persisted[k]]
        is_vuln = len(exploited) > 0
        res = {
            "endpoint": endpoint,
            "vulnerability_type": "OWASP API3:2023 - Broken Object Property Level Authorization",
            "severity": "HIGH" if is_vuln else "LOW",
            "is_vulnerable": is_vuln,
            "exploited_fields": exploited,
            "remediation": "Implement strict Data Transfer Object (DTO) schema with property whitelisting."
        }
        if is_vuln:
            self.findings.append(res)
        return res

    def audit_function_level_auth(self, endpoint: str, method: str, role: str, status: int) -> Dict[str, Any]:
        is_admin_ep = any(p in endpoint for p in ["/admin", "/settlement", "/refund"])
        is_bypass = is_admin_ep and role.lower() in ["user", "guest"] and status in [200, 201]
        res = {
            "endpoint": endpoint,
            "method": method,
            "severity": "CRITICAL" if is_bypass else "LOW",
            "is_vulnerable": is_bypass,
            "remediation": "Enforce Role-Based Access Control (RBAC) middleware checks."
        }
        if is_bypass:
            self.findings.append(res)
        return res
