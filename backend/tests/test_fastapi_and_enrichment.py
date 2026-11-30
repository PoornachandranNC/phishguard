"""Tests for B3 async enrichment, S1 Google Safe Browsing, S2 VirusTotal, and B8 FastAPI ASGI app."""

import asyncio
import os
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

_TMP_DIR = tempfile.mkdtemp(prefix="phishguard_fastapi_tests_")
os.environ["SCAN_LOG_PATH"] = os.path.join(_TMP_DIR, "scan_events.jsonl")
os.environ["ENRICHMENT_LIVE_NET"] = "0"

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from fastapi.testclient import TestClient  # noqa: E402
import enrichment  # noqa: E402
import fastapi_app  # noqa: E402
import app as pg_core  # noqa: E402


class EnrichmentAndFastAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(fastapi_app.app)

    def setUp(self):
        with pg_core._mem_cache._lock:
            pg_core._mem_cache._store.clear()
        os.environ.pop("API_KEYS", None)
        os.environ.pop("ADMIN_API_KEY", None)
        os.environ.pop("GOOGLE_SAFE_BROWSING_API_KEY", None)
        os.environ.pop("VIRUSTOTAL_API_KEY", None)

    def test_b3_s1_s2_disabled_when_keys_unset(self):
        res = asyncio.run(enrichment.enrich_url_async("https://www.google.com"))
        self.assertFalse(res["google_safe_browsing"]["configured"])
        self.assertEqual(res["google_safe_browsing"]["status"], "disabled")
        self.assertFalse(res["virustotal"]["configured"])
        self.assertEqual(res["virustotal"]["status"], "disabled")
        self.assertFalse(res["external_threat_flagged"])

    def test_s1_google_safe_browsing_and_s2_virustotal_mocked(self):
        os.environ["GOOGLE_SAFE_BROWSING_API_KEY"] = "fake_gsb_key"
        os.environ["VIRUSTOTAL_API_KEY"] = "fake_vt_key"

        gsb_resp = MagicMock(status_code=200)
        gsb_resp.json.return_value = {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}

        vt_resp = MagicMock(status_code=200)
        vt_resp.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 1, "harmless": 60, "undetected": 10}}}
        }

        mock_client = AsyncMock()
        mock_client.__aenter__.return_value = mock_client
        mock_client.__aexit__.return_value = False
        mock_client.post.return_value = gsb_resp
        mock_client.get.return_value = vt_resp

        with patch("enrichment.httpx.AsyncClient", return_value=mock_client):
            res = asyncio.run(enrichment.enrich_url_async("http://evil-phish.example/login"))

        self.assertEqual(res["google_safe_browsing"]["status"], "threat")
        self.assertIn("SOCIAL_ENGINEERING", res["google_safe_browsing"]["matches"])
        self.assertEqual(res["virustotal"]["status"], "malicious")
        self.assertEqual(res["virustotal"]["malicious"], 5)
        self.assertTrue(res["external_threat_flagged"])

    def test_b8_fastapi_health_and_swagger_docs(self):
        h = self.client.get("/health")
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.json()["engine"], "fastapi-asgi")
        self.assertEqual(h.headers.get("X-Content-Type-Options"), "nosniff")

        docs = self.client.get("/docs")
        self.assertEqual(docs.status_code, 200)
        schema = self.client.get("/openapi.json")
        self.assertEqual(schema.status_code, 200)
        self.assertIn("/predict", schema.json()["paths"])

    def test_b8_fastapi_predict_and_batch_and_auth(self):
        r = self.client.post("/predict", json={"url": "https://www.wikipedia.org", "enrich": True})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["prediction"], "Legitimate")
        self.assertIn("threat_intel", body)

        batch = self.client.post(
            "/predict/batch",
            json={"urls": ["https://github.com", "http://127.0.0.1/admin"]},
        )
        self.assertEqual(batch.status_code, 200)
        bjson = batch.json()
        self.assertEqual(bjson["count"], 2)
        self.assertEqual(bjson["error_count"], 1)

        os.environ["API_KEYS"] = "fastapi_key_1"
        unauth = self.client.post("/predict", json={"url": "https://github.com"})
        self.assertEqual(unauth.status_code, 401)

        ok = self.client.post(
            "/predict",
            json={"url": "https://github.com"},
            headers={"X-API-Key": "fastapi_key_1"},
        )
        self.assertEqual(ok.status_code, 200)

    def test_b8_fastapi_metrics_and_analytics(self):
        m = self.client.get("/metrics?format=json")
        self.assertEqual(m.status_code, 200)
        self.assertIn("requests_total", m.json())

        a = self.client.get("/analytics/summary")
        self.assertEqual(a.status_code, 200)
        self.assertIn("total_scans", a.json())


if __name__ == "__main__":
    unittest.main(verbosity=2)
