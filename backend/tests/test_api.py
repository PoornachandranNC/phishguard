"""Automated test suite for PhishGuard Flask API (V5 M2+M3+M4)."""

import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

# Redirect telemetry scan log to a temp file before importing app
_TMP_TEST_DIR = tempfile.mkdtemp(prefix="phishguard_tests_")
os.environ["SCAN_LOG_PATH"] = os.path.join(_TMP_TEST_DIR, "scan_events.jsonl")
os.environ.setdefault("ENRICHMENT_LIVE_NET", "0")

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import app as pg_app  # noqa: E402


class PhishGuardAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pg_app.app.config["TESTING"] = True
        pg_app.metrics.set_log_dir(_TMP_TEST_DIR)
        cls.client = pg_app.app.test_client()

    def setUp(self):
        with pg_app._mem_cache._lock:
            pg_app._mem_cache._store.clear()
        pg_app.limiter.reset()
        os.environ.pop("API_KEYS", None)
        os.environ.pop("ADMIN_API_KEY", None)

    def test_health_endpoint_and_security_headers(self):
        root = self.client.get("/")
        self.assertEqual(root.status_code, 200)
        self.assertEqual(root.get_json()["service"], "PhishGuard API")

        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["features"], 56)
        self.assertEqual(data["version"], "v5")
        self.assertTrue(data["ssrf_enabled"])
        self.assertIn(data["cache_backend"], ("memory", "redis"))
        self.assertFalse(data["auth_enabled"])

        # S4 security headers + B5 request ID
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'none'", res.headers.get("Content-Security-Policy", ""))
        self.assertIn("X-RateLimit-Limit", res.headers)
        self.assertTrue(res.headers.get("X-Request-ID"))

    def test_rate_status_endpoint(self):
        res = self.client.get("/rate-status")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("limits", data)
        self.assertIn("predict_per_minute", data["limits"])

    def test_cors_allows_chrome_extension_origin(self):
        res = self.client.options(
            "/predict",
            headers={
                "Origin": "chrome-extension://abcdefghijklmnop",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type, X-API-Key",
            },
        )
        self.assertIn(res.status_code, (200, 204))
        self.assertEqual(
            res.headers.get("Access-Control-Allow-Origin"),
            "chrome-extension://abcdefghijklmnop",
        )

    def test_predict_legitimate_and_cache_hit(self):
        payload = {"url": "https://www.wikipedia.org"}
        r1 = self.client.post("/predict", json=payload)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.headers.get("Cache-Control"), "no-store")
        d1 = r1.get_json()
        self.assertEqual(d1["prediction"], "Legitimate")
        self.assertFalse(d1["cached"])
        self.assertEqual(len(d1["feature_values"]), 56)

        r2 = self.client.post("/predict", json=payload)
        self.assertEqual(r2.status_code, 200)
        d2 = r2.get_json()
        self.assertTrue(d2["cached"])
        self.assertEqual(d2["prediction"], d1["prediction"])

    def test_predict_phishing_url(self):
        res = self.client.post(
            "/predict",
            json={"url": "http://paypal-secure-login.verify-account.xyz/update/password"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["prediction"], "Phishing")
        self.assertEqual(data["prediction_class"], 1)
        self.assertGreater(len(data["reasons"]), 0)

    def test_false_positive_regressions_and_spoof_resistance(self):
        legit_urls = [
            "https://www.google.com/",
            "https://github.com/",
            "https://phishguard-phi-green.vercel.app/",
            "https://phishguard-phi-green.vercel.app/privacy",
            "https://docs.google.com/document/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms/edit",
            "https://accounts.google.com/ServiceLogin?continue=https://mail.google.com/mail/",
            "https://chatgpt.com/c/6745a1b2-1234-5678-9abc-def012345678",
        ]
        for idx, u in enumerate(legit_urls):
            with self.subTest(legit_url=u):
                res = self.client.post(
                    "/predict",
                    json={"url": u, "enrich": False},
                    headers={"X-Forwarded-For": f"198.51.100.{idx + 1}"},
                )
                self.assertEqual(res.status_code, 200)
                self.assertEqual(res.get_json()["prediction"], "Legitimate", f"False positive on {u}")

        phishing_urls = [
            "http://paypal-secure-login.verify-account.xyz/update/password",
            "https://google.com@evil-phish.xyz/login",
            "https://paypal-secure-verify.vercel.app/login/update",
        ]
        for idx, u in enumerate(phishing_urls):
            with self.subTest(phishing_url=u):
                res = self.client.post(
                    "/predict",
                    json={"url": u, "enrich": False},
                    headers={"X-Forwarded-For": f"198.51.100.{50 + idx}"},
                )
                self.assertEqual(res.status_code, 200)
                self.assertEqual(res.get_json()["prediction"], "Phishing", f"Missed phishing on {u}")

    def test_xgb_native_shap_mode(self):
        os.environ["SHAP_MODE"] = "xgb_native"
        try:
            res = self.client.post(
                "/predict",
                json={"url": "http://paypal-secure-login.verify-account.xyz/update/password", "enrich": False},
            )
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertEqual(data["prediction"], "Phishing")
            self.assertGreater(len(data["reasons"]), 0)
        finally:
            os.environ.pop("SHAP_MODE", None)

    def test_ssrf_blocks_dangerous_urls(self):
        blocked_urls = [
            "http://localhost/admin",
            "http://127.0.0.1:8080/secret",
            "http://192.168.1.1/login",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "ftp://example.com/file",
        ]
        for idx, bad_url in enumerate(blocked_urls):
            with self.subTest(url=bad_url):
                res = self.client.post(
                    "/predict",
                    json={"url": bad_url},
                    headers={"X-Forwarded-For": f"10.20.0.{idx + 1}"},
                )
                self.assertEqual(res.status_code, 400, f"Expected 400 for {bad_url}")
                data = res.get_json()
                self.assertEqual(data["error"], "URL rejected for security reasons.")

    def test_rate_limit_burst_returns_429_json(self):
        warm = self.client.post(
            "/predict",
            json={"url": "https://www.google.com"},
            headers={"X-Forwarded-For": "203.0.113.98"},
        )
        self.assertEqual(warm.status_code, 200)

        statuses = []
        last_body = None
        for _ in range(6):
            res = self.client.post(
                "/predict",
                json={"url": "https://www.google.com"},
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
            statuses.append(res.status_code)
            last_body = res.get_json()
        self.assertEqual(statuses[:5], [200, 200, 200, 200, 200])
        self.assertEqual(statuses[5], 429)
        self.assertIn("Rate limit exceeded", last_body.get("error", ""))

    def test_predict_validation_errors(self):
        self.assertEqual(self.client.post("/predict", json={}).status_code, 400)
        self.assertEqual(self.client.post("/predict", json={"url": "ab"}).status_code, 400)
        self.assertEqual(self.client.post("/predict", json={"url": "a" * 2050}).status_code, 400)

    def test_batch_predict_endpoint(self):
        res = self.client.post(
            "/predict/batch",
            json={
                "urls": [
                    "https://github.com",
                    "http://paypal-secure-login.verify-account.xyz/update/password",
                    "http://127.0.0.1/admin",
                ]
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["count"], 3)
        self.assertEqual(data["error_count"], 1)
        self.assertGreaterEqual(data["phishing_count"], 1)
        self.assertTrue(data["results"][0]["ok"])
        self.assertFalse(data["results"][2]["ok"])
        self.assertEqual(data["results"][2]["status"], 400)

    def test_batch_predict_rejects_oversized_or_empty(self):
        self.assertEqual(self.client.post("/predict/batch", json={"urls": []}).status_code, 400)
        too_many = [f"https://example{i}.com" for i in range(21)]
        self.assertEqual(self.client.post("/predict/batch", json={"urls": too_many}).status_code, 400)

    def test_feedback_validation_and_success(self):
        bad = self.client.post("/feedback", json={"url": "https://example.com", "reported_label": "Unknown"})
        self.assertEqual(bad.status_code, 400)

        orig_root = pg_app.ROOT_DIR
        with tempfile.TemporaryDirectory() as tmpdir:
            pg_app.ROOT_DIR = tmpdir
            try:
                ok = self.client.post(
                    "/feedback",
                    json={
                        "url": "https://example.com",
                        "reported_label": "Legitimate",
                        "model_prediction": "Legitimate",
                    },
                )
                self.assertEqual(ok.status_code, 200)
                self.assertTrue(ok.get_json()["ok"])
                log_file = os.path.join(tmpdir, "feedback_log.jsonl")
                self.assertTrue(os.path.exists(log_file))
                with open(log_file, "r", encoding="utf-8") as fh:
                    entry = json.loads(fh.readline())
                self.assertEqual(entry["url"], "https://example.com")
            finally:
                pg_app.ROOT_DIR = orig_root

    def test_b5_metrics_prometheus_and_json(self):
        prom = self.client.get("/metrics")
        self.assertEqual(prom.status_code, 200)
        body = prom.get_data(as_text=True)
        self.assertIn("phishguard_requests_total", body)
        self.assertIn("phishguard_predictions_total", body)

        js = self.client.get("/metrics?format=json")
        self.assertEqual(js.status_code, 200)
        data = js.get_json()
        self.assertIn("uptime_seconds", data)
        self.assertIn("latency_ms", data)

    def test_b7_api_key_and_jwt_and_admin_auth(self):
        os.environ["API_KEYS"] = "pg_test_key_123"
        os.environ["ADMIN_API_KEY"] = "pg_admin_secret"

        # Without key -> 401 on /predict, 403 on /analytics/summary
        self.assertEqual(
            self.client.post("/predict", json={"url": "https://example.com"}).status_code,
            401,
        )
        self.assertEqual(self.client.get("/analytics/summary").status_code, 403)

        # With X-API-Key -> 200 on /predict
        ok = self.client.post(
            "/predict",
            json={"url": "https://example.com"},
            headers={"X-API-Key": "pg_test_key_123"},
        )
        self.assertEqual(ok.status_code, 200)

        # Exchange API key for HS256 JWT token and call /predict with Bearer token
        tok_res = self.client.post(
            "/auth/token",
            json={"api_key": "pg_test_key_123", "subject": "ext-test"},
        )
        self.assertEqual(tok_res.status_code, 200)
        token = tok_res.get_json()["access_token"]
        bearer_ok = self.client.post(
            "/predict",
            json={"url": "https://example.com"},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(bearer_ok.status_code, 200)

        # Standard key cannot access admin analytics, admin key can
        self.assertEqual(
            self.client.get("/analytics/summary", headers={"X-API-Key": "pg_test_key_123"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.get("/analytics/summary", headers={"X-API-Key": "pg_admin_secret"}).status_code,
            200,
        )

    def test_a1_a3_analytics_summary_and_threat_feed(self):
        # Ensure at least one phishing scan is recorded
        self.client.post(
            "/predict",
            json={"url": "http://paypal-secure-login.verify-account.xyz/update/password"},
        )
        summary_res = self.client.get("/analytics/summary?granularity=hour")
        self.assertEqual(summary_res.status_code, 200)
        summary = summary_res.get_json()
        self.assertGreaterEqual(summary["total_scans"], 1)
        self.assertGreaterEqual(summary["phishing_detected"], 1)
        self.assertIsInstance(summary["trends"], list)
        self.assertIsInstance(summary["top_phishing_domains"], list)

        feed_json = self.client.get("/analytics/threat-feed?format=json")
        self.assertEqual(feed_json.status_code, 200)
        self.assertGreaterEqual(feed_json.get_json()["count"], 1)

        feed_csv = self.client.get("/analytics/threat-feed?format=csv")
        self.assertEqual(feed_csv.status_code, 200)
        self.assertIn("text/csv", feed_csv.content_type)
        csv_text = feed_csv.get_data(as_text=True)
        self.assertIn("ts,url,domain,confidence", csv_text)

    def test_v4_m3_m4_features_wire_into_prediction(self):
        old_legit_intel = {
            "dns_tls": {"status": "resolved", "resolved_ips": ["93.184.216.34"], "tls": {"valid": True}},
            "m3_m4_features": {
                "Domain_Age_Days": 7500.0,
                "Domain_Expiry_Days": 1200.0,
                "WHOIS_Registrar_Known": 1.0,
                "DNS_TTL_Seconds": 3600.0,
                "DNS_IP_Count": 3.0,
                "MX_Record_Present": 1.0,
                "TLS_Valid": 1.0,
                "TLS_Cert_Age_Days": 60.0,
                "TLS_Days_Remaining": 300.0,
                "TLS_Validity_Span_Days": 360.0,
                "TLS_SAN_Count": 4.0,
                "TLS_Wildcard_Cert": 0.0,
            },
            "google_safe_browsing": {"configured": False, "status": "disabled", "matches": []},
            "virustotal": {"configured": False, "status": "disabled"},
            "external_threat_flagged": False,
        }
        new_risky_intel = {
            "dns_tls": {"status": "resolved", "resolved_ips": ["198.51.100.77"], "tls": {"valid": False}},
            "m3_m4_features": {
                "Domain_Age_Days": 2.0,
                "Domain_Expiry_Days": 363.0,
                "WHOIS_Registrar_Known": 1.0,
                "DNS_TTL_Seconds": 60.0,
                "DNS_IP_Count": 1.0,
                "MX_Record_Present": 0.0,
                "TLS_Valid": 0.0,
                "TLS_Cert_Age_Days": -1.0,
                "TLS_Days_Remaining": -1.0,
                "TLS_Validity_Span_Days": -1.0,
                "TLS_SAN_Count": -1.0,
                "TLS_Wildcard_Cert": -1.0,
            },
            "google_safe_browsing": {"configured": False, "status": "disabled", "matches": []},
            "virustotal": {"configured": False, "status": "disabled"},
            "external_threat_flagged": False,
        }

        with patch.object(pg_app, "enrich_url_sync", return_value=old_legit_intel):
            r_old = self.client.post(
                "/predict",
                json={"url": "https://neutral-domain-example.org/portal", "enrich": True},
                headers={"X-Forwarded-For": "198.51.100.51"},
            )
        self.assertEqual(r_old.status_code, 200)
        d_old = r_old.get_json()
        self.assertEqual(d_old["feature_values"]["Domain_Age_Days"], 7500.0)
        self.assertEqual(d_old["feature_values"]["TLS_Valid"], 1.0)
        self.assertEqual(d_old["version"], "v5")

        with pg_app._mem_cache._lock:
            pg_app._mem_cache._store.clear()

        with patch.object(pg_app, "enrich_url_sync", return_value=new_risky_intel):
            r_new = self.client.post(
                "/predict",
                json={"url": "https://neutral-domain-example.org/portal", "enrich": True},
                headers={"X-Forwarded-For": "198.51.100.52"},
            )
        self.assertEqual(r_new.status_code, 200)
        d_new = r_new.get_json()
        self.assertEqual(d_new["feature_values"]["Domain_Age_Days"], 2.0)
        self.assertGreater(d_new["phishing_probability"], d_old["phishing_probability"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
