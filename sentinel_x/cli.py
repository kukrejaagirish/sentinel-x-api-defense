"""
SENTINEL-X CLI Threat Hunter
Author: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
"""
import sys
from sentinel_x.core.bola_hunter import BOLAHunter
from sentinel_x.core.jwt_sentinel import JWTSentinel
from sentinel_x.core.bfla_auditor import BFLAAuditor
from sentinel_x.core.rate_limit_sentinel import RateLimitSentinel
from sentinel_x.core.threat_scorecard import ThreatScorecard

def main():
    print("SENTINEL-X v1.0.0 | Author: Mr. Girish Ramesh Kukreja (Cybersecurity Researcher)")
    print("[*] Running OWASP API Top 10 Audit across Banking Endpoints...")
    bola = BOLAHunter()
    b1 = bola.analyze_endpoint(
        endpoint="/api/v1/accounts/acc_99214/statement",
        method="GET",
        auth_context_a={"user_id": "usr_alpha", "tenant_id": "tnt_icici_prod"},
        auth_context_b={"user_id": "usr_bravo", "tenant_id": "tnt_attacker_dev"},
        object_id="acc_99214",
        simulated_response_status=200,
        simulated_response_body={"account_id": "acc_99214", "owner_id": "usr_alpha", "balance": 450000.0, "tenant_id": "tnt_icici_prod"}
    )
    jwt_sec = JWTSentinel()
    dummy_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkdpcmlzaCBLdWtyZWphIiwiaWF0IjoxNTE2MjM5MDIyfQ.mock_sig"
    j1 = jwt_sec.test_alg_none_vulnerability(dummy_jwt)

    bfla = BFLAAuditor()
    m1 = bfla.audit_mass_assignment(
        endpoint="/api/v1/users/profile/update",
        submitted={"full_name": "Attacker", "is_admin": True, "balance": 10000000},
        persisted={"full_name": "Attacker", "is_admin": True, "balance": 10000000}
    )

    rl = RateLimitSentinel()
    r1 = rl.evaluate_endpoint_velocity(endpoint="/auth/otp/verify", req_limit=120, has_cluster=False, has_captcha=False)

    all_findings = bola.findings + jwt_sec.findings + bfla.findings + rl.findings
    sc = ThreatScorecard(all_findings).generate_report()
    print(f"Health Score: {sc['api_health_score']}/100 | Posture: {sc['threat_posture']}")
    print(f"RBI Compliance: {sc['rbi_csf_compliance_status']}")

if __name__ == "__main__":
    main()
