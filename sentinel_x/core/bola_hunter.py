"""
SENTINEL-X Broken Object Level Authorization (BOLA / IDOR) Engine
OWASP API1:2023 & MITRE ATT&CK T1190
Author: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
"""
import re
from typing import Dict, List, Any

class BOLAHunter:
    def __init__(self, tenant_id_header: str = "X-Tenant-ID"):
        self.tenant_id_header = tenant_id_header
        self.findings: List[Dict[str, Any]] = []

    def analyze_endpoint(
        self,
        endpoint: str,
        method: str,
        auth_context_a: Dict[str, Any],
        auth_context_b: Dict[str, Any],
        object_id: str,
        simulated_response_status: int,
        simulated_response_body: Dict[str, Any]
    ) -> Dict[str, Any]:
        is_bola = False
        user_a = auth_context_a.get("user_id")
        user_b = auth_context_b.get("user_id")
        tenant_a = auth_context_a.get("tenant_id")
        tenant_b = auth_context_b.get("tenant_id")

        returned_owner = simulated_response_body.get("owner_id") or simulated_response_body.get("user_id")
        returned_tenant = simulated_response_body.get("tenant_id")

        if simulated_response_status in [200, 201]:
            if (returned_owner and returned_owner == user_a and user_a != user_b) or \
               (returned_tenant and returned_tenant == tenant_a and tenant_a != tenant_b):
                is_bola = True

        evidence = ""
        if is_bola:
            evidence = (
                f"Tenant '{tenant_b}' (User '{user_b}') successfully accessed resource '{object_id}' "
                f"belonging to Tenant '{tenant_a}' (User '{user_a}') via {method} {endpoint}."
            )

        finding = {
            "endpoint": endpoint,
            "method": method,
            "vulnerability_type": "OWASP API1:2023 - Broken Object Level Authorization (BOLA/IDOR)",
            "severity": "CRITICAL" if is_bola else "LOW",
            "is_vulnerable": is_bola,
            "evidence": evidence,
            "mitre_technique": "T1190 (Exploit Public-Facing Application) / T1078 (Valid Accounts)",
            "remediation": "Enforce strict tenant and object ownership validation in database queries."
        }
        if is_bola:
            self.findings.append(finding)
        return finding
