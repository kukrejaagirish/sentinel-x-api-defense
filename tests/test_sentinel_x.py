"""
Unit Tests for SENTINEL-X API Defense Engine
Author: Mr. Girish Ramesh Kukreja
"""
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import unittest, base64, hmac, hashlib
from sentinel_x.core.bola_hunter import BOLAHunter
from sentinel_x.core.jwt_sentinel import JWTSentinel
from sentinel_x.core.bfla_auditor import BFLAAuditor
from sentinel_x.core.rate_limit_sentinel import RateLimitSentinel
from sentinel_x.core.threat_scorecard import ThreatScorecard

class TestSentinelX(unittest.TestCase):
    def test_bola_detected(self):
        h = BOLAHunter()
        res = h.analyze_endpoint("/api/v1/acc/1", "GET", {"user_id":"u1","tenant_id":"t1"}, {"user_id":"u2","tenant_id":"t2"}, "1", 200, {"user_id":"u1","tenant_id":"t1"})
        self.assertTrue(res["is_vulnerable"])

    def test_bola_safe(self):
        h = BOLAHunter()
        res = h.analyze_endpoint("/api/v1/acc/1", "GET", {"user_id":"u1","tenant_id":"t1"}, {"user_id":"u1","tenant_id":"t1"}, "1", 200, {"user_id":"u1","tenant_id":"t1"})
        self.assertFalse(res["is_vulnerable"])

    def test_jwt_alg_none(self):
        j = JWTSentinel()
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig"
        res = j.test_alg_none_vulnerability(token)
        self.assertTrue(res["vulnerable"])

    def test_jwt_weak_secret(self):
        j = JWTSentinel()
        h = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
        p = base64.urlsafe_b64encode(b'{"sub":"123"}').decode().rstrip("=")
        sig = base64.urlsafe_b64encode(hmac.new(b"secret", f"{h}.{p}".encode(), hashlib.sha256).digest()).decode().rstrip("=")
        res = j.check_weak_hmac_secret(f"{h}.{p}.{sig}")
        self.assertTrue(res["vulnerable"])

    def test_mass_assignment(self):
        b = BFLAAuditor()
        res = b.audit_mass_assignment("/me", {"is_admin": True}, {"is_admin": True})
        self.assertTrue(res["is_vulnerable"])

    def test_scorecard(self):
        sc = ThreatScorecard([{"severity": "CRITICAL"}]).generate_report()
        self.assertEqual(sc["api_health_score"], 75)
        self.assertEqual(sc["author"], "Mr. Girish Ramesh Kukreja")

if __name__ == "__main__":
    unittest.main()
