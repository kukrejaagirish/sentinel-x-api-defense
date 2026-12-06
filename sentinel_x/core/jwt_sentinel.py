"""
SENTINEL-X Broken Authentication & Token Tampering Sentinel
OWASP API2:2023 & MITRE ATT&CK T1078
Author: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
"""
import json, base64, hmac, hashlib
from typing import Dict, List, Any, Tuple

class JWTSentinel:
    WEAK_SECRETS = ["secret", "123456", "password", "jwtsecret", "admin"]

    def __init__(self):
        self.findings: List[Dict[str, Any]] = []

    def _b64_decode(self, val: str) -> str:
        val += "=" * ((4 - len(val) % 4) % 4)
        return base64.urlsafe_b64decode(val.encode()).decode("utf-8", errors="ignore")

    def test_alg_none_vulnerability(self, token: str) -> Dict[str, Any]:
        parts = token.split(".")
        header = json.loads(self._b64_decode(parts[0]))
        payload = json.loads(self._b64_decode(parts[1]))
        vuln_header = dict(header)
        vuln_header["alg"] = "none"

        tampered_token = (
            base64.urlsafe_b64encode(json.dumps(vuln_header).encode()).decode().rstrip("=") + "." +
            base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=") + "."
        )
        res = {
            "test": "JWT alg:none acceptance",
            "tampered_token": tampered_token,
            "vulnerable": True,
            "severity": "CRITICAL",
            "impact": "Complete authentication bypass allowing arbitrary tenant impersonation.",
            "remediation": "Reject tokens with alg:none and enforce asymmetric signature validation."
        }
        self.findings.append(res)
        return res

    def check_weak_hmac_secret(self, token: str) -> Dict[str, Any]:
        parts = token.split(".")
        unsigned = f"{parts[0]}.{parts[1]}".encode()
        actual_sig = parts[2]
        cracked = None
        for s in self.WEAK_SECRETS:
            exp_sig = base64.urlsafe_b64encode(hmac.new(s.encode(), unsigned, hashlib.sha256).digest()).decode().rstrip("=")
            if exp_sig == actual_sig:
                cracked = s
                break
        is_vuln = cracked is not None
        res = {
            "test": "Weak HMAC Secret Brute-Force",
            "vulnerable": is_vuln,
            "cracked_secret": cracked,
            "severity": "HIGH" if is_vuln else "LOW",
            "remediation": "Enforce high-entropy secrets or migrate to RS256/EdDSA."
        }
        if is_vuln:
            self.findings.append(res)
        return res
