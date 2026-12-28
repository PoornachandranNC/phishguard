"""Tests for M6 feedback export endpoints, anti-poisoning validation, and incremental retraining."""

import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

import pandas as pd

_TMP_DIR = tempfile.mkdtemp(prefix="phishguard_m6_tests_")
os.environ["SCAN_LOG_PATH"] = os.path.join(_TMP_DIR, "scan_events.jsonl")
os.environ["ENRICHMENT_LIVE_NET"] = "0"

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
V4_DIR = os.path.join(ROOT_DIR, "phishguard_v4")

for p in (BACKEND_DIR, V4_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import app as pg_app  # noqa: E402
import fastapi_app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from feature_extractor import FEATURE_COLUMNS, extract_features  # noqa: E402
import retrain_feedback as m6  # noqa: E402
import train_v4  # noqa: E402


class M6IncrementalRetrainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pg_app.app.config["TESTING"] = True
        cls.flask_client = pg_app.app.test_client()
        cls.fastapi_client = TestClient(fastapi_app.app)

    def setUp(self):
        self._prev_fb_path = os.environ.get("FEEDBACK_LOG_PATH")
        os.environ["FEEDBACK_LOG_PATH"] = os.path.join(_TMP_DIR, "feedback_log.jsonl")
        os.environ.pop("API_KEYS", None)
        os.environ.pop("ADMIN_API_KEY", None)
        pg_app.limiter.reset()
        fb_path = os.environ["FEEDBACK_LOG_PATH"]
        if os.path.exists(fb_path):
            os.remove(fb_path)

    def tearDown(self):
        if self._prev_fb_path is None:
            os.environ.pop("FEEDBACK_LOG_PATH", None)
        else:
            os.environ["FEEDBACK_LOG_PATH"] = self._prev_fb_path

    def test_feedback_export_endpoints_and_admin_auth(self):
        os.environ["ADMIN_API_KEY"] = "m6_admin_secret"

        # Submit one False Negative and one False Positive via Flask + FastAPI
        r1 = self.flask_client.post(
            "/feedback",
            json={
                "url": "https://missed-phish-example.xyz/login",
                "reported_label": "Phishing",
                "model_prediction": "Legitimate",
            },
        )
        self.assertEqual(r1.status_code, 200)

        r2 = self.fastapi_client.post(
            "/feedback",
            json={
                "url": "https://good-saas-docs.org/guide/start",
                "reported_label": "Legitimate",
                "model_prediction": "Phishing",
            },
        )
        self.assertEqual(r2.status_code, 200)

        # Requires admin auth
        self.assertEqual(self.flask_client.get("/analytics/feedback").status_code, 403)
        self.assertEqual(self.fastapi_client.get("/analytics/feedback").status_code, 403)

        # JSON export
        ok_json = self.flask_client.get(
            "/analytics/feedback?format=json",
            headers={"X-API-Key": "m6_admin_secret"},
        )
        self.assertEqual(ok_json.status_code, 200)
        payload = ok_json.get_json()
        self.assertEqual(payload["count"], 2)

        # JSONL & CSV exports via FastAPI
        ok_jsonl = self.fastapi_client.get(
            "/analytics/feedback?format=jsonl",
            headers={"X-API-Key": "m6_admin_secret"},
        )
        self.assertEqual(ok_jsonl.status_code, 200)
        lines = [ln for ln in ok_jsonl.text.strip().splitlines() if ln]
        self.assertEqual(len(lines), 2)

        ok_csv = self.fastapi_client.get(
            "/analytics/feedback?format=csv",
            headers={"X-API-Key": "m6_admin_secret"},
        )
        self.assertEqual(ok_csv.status_code, 200)
        self.assertIn("ts,url,reported_label,model_prediction,ip", ok_csv.text)

    def test_anti_poisoning_validation_and_consensus(self):
        entries = [
            # Poisoning attempt on trusted domain -> rejected
            {"url": "https://www.google.com/", "reported_label": "Phishing", "ip": "1.1.1.1"},
            {"url": "https://phishguard-phi-green.vercel.app/", "reported_label": "Phishing", "ip": "1.1.1.2"},
            # Private/SSRF URL -> rejected
            {"url": "http://127.0.0.1/admin", "reported_label": "Phishing", "ip": "1.1.1.3"},
            # Conflicting 2-vs-1 majority -> Legitimate wins (consensus 0.667 >= 0.6)
            {"url": "https://unknown-blog.example.org/post/1", "reported_label": "Legitimate", "ip": "2.2.2.1"},
            {"url": "https://unknown-blog.example.org/post/1", "reported_label": "Legitimate", "ip": "2.2.2.2"},
            {"url": "https://unknown-blog.example.org/post/1", "reported_label": "Phishing", "ip": "2.2.2.3"},
            # Exact 1-vs-1 tie -> rejected
            {"url": "https://ambiguous-site.example.org/login", "reported_label": "Legitimate", "ip": "3.3.3.1"},
            {"url": "https://ambiguous-site.example.org/login", "reported_label": "Phishing", "ip": "3.3.3.2"},
            # Valid False Negative with 2 votes
            {
                "url": "https://fresh-credential-kit.xyz/verify",
                "reported_label": "Phishing",
                "model_prediction": "Legitimate",
                "ip": "4.4.4.1",
            },
            {
                "url": "https://fresh-credential-kit.xyz/verify",
                "reported_label": "Phishing",
                "model_prediction": "Legitimate",
                "ip": "4.4.4.2",
            },
        ]

        accepted, rejected = m6.validate_feedback_entries(entries, min_votes=2, consensus_ratio=0.6)
        self.assertEqual(rejected.get("trusted_domain_protected"), 2)
        self.assertEqual(rejected.get("invalid_entry"), 1)
        self.assertEqual(rejected.get("tie_no_consensus"), 1)

        by_url = {r["url"]: r for r in accepted}
        self.assertEqual(len(by_url), 2)
        self.assertEqual(by_url["https://unknown-blog.example.org/post/1"]["label"], 0)
        self.assertEqual(by_url["https://fresh-credential-kit.xyz/verify"]["label"], 1)

    def test_regression_gate_and_mini_retrain_end_to_end(self):
        tmp_work = tempfile.mkdtemp(prefix="phishguard_m6_retrain_")
        fb_file = os.path.join(tmp_work, "feedback.jsonl")
        live_csv = os.path.join(tmp_work, "live.csv")
        baseline_json = os.path.join(tmp_work, "baseline.json")
        staging = os.path.join(tmp_work, "staging")
        promote_dir = os.path.join(tmp_work, "promoted_root")
        os.makedirs(promote_dir, exist_ok=True)

        # Build compact synthetic 48-feature rows for fast deterministic retraining test
        legit_urls = [f"https://safe-org-{i}.org/docs/page" for i in range(10)]
        phish_urls = [f"http://paypal-verify-{i}.xyz/login/update" for i in range(10)]

        def _make_rows(urls, label):
            out = []
            for idx, u in enumerate(urls):
                net = {
                    "Domain_Age_Days": 3000.0 if label == 0 else 5.0,
                    "Domain_Expiry_Days": 800.0 if label == 0 else 360.0,
                    "WHOIS_Registrar_Known": 1.0,
                    "DNS_TTL_Seconds": 3600.0 if label == 0 else 60.0,
                    "DNS_IP_Count": 2.0 if label == 0 else 1.0,
                    "MX_Record_Present": 1.0 if label == 0 else 0.0,
                    "TLS_Valid": 1.0 if label == 0 else 0.0,
                    "TLS_Cert_Age_Days": 45.0 if label == 0 else -1.0,
                    "TLS_Days_Remaining": 300.0 if label == 0 else -1.0,
                    "TLS_Validity_Span_Days": 365.0 if label == 0 else -1.0,
                    "TLS_SAN_Count": 2.0 if label == 0 else -1.0,
                    "TLS_Wildcard_Cert": 0.0 if label == 0 else -1.0,
                }
                row = extract_features(u, network_features=net).iloc[0].to_dict()
                row["URL"] = u
                row["Label"] = label
                row["RegDomain"] = f"dom-{label}-{idx}.example"
                out.append(row)
            return out

        live_df = pd.DataFrame(_make_rows(legit_urls, 0) + _make_rows(phish_urls, 1))
        live_df.to_csv(live_csv, index=False)

        # Tiny 60k stand-in (20 rows)
        df60 = pd.DataFrame(_make_rows([f"https://legit60-{i}.com" for i in range(12)], 0)
                            + _make_rows([f"http://evil60-{i}.top/login" for i in range(12)], 1))

        # Write 2 feedback reports (1 FN, 1 FP)
        with open(fb_file, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"url": "http://new-missed-phish.xyz/signin", "reported_label": "Phishing", "ip": "9.9.9.1"}) + "\n")
            fh.write(json.dumps({"url": "https://new-safe-portal.org/guide", "reported_label": "Legitimate", "ip": "9.9.9.2"}) + "\n")

        # Baseline easily passable (90.0%) and strict failing baseline (101.0%) checks
        with open(baseline_json, "w", encoding="utf-8") as fh:
            json.dump({
                "live_test": {"Ensemble": {"f1": 80.0}},
                "offline_60k_test": {"Ensemble": {"accuracy": 80.0}},
            }, fh)

        with patch.object(train_v4, "_load_or_build_60k", return_value=df60):
            # Speed up trees for unit test
            orig_train = train_v4.train_and_evaluate
            def _fast_train(ldf, d60, out_dir=staging, live_weight=12.0):
                return orig_train(ldf, d60, out_dir=out_dir, live_weight=live_weight, rf_estimators=10, xgb_estimators=10)

            with patch.object(train_v4, "train_and_evaluate", side_effect=_fast_train):
                res = m6.run_incremental_retrain(
                    feedback_file=fb_file,
                    live_csv_path=live_csv,
                    baseline_report_path=baseline_json,
                    staging_dir=staging,
                    archive_dir=None,
                    promote_root_dir=promote_dir,
                    history_log_path=os.path.join(tmp_work, "history.jsonl"),
                    probe_live=False,
                    allow_unresolved=True,
                    promote=True,
                )

        self.assertEqual(res["validated_feedback_count"], 2)
        self.assertEqual(res["extracted_rows"], 2)
        self.assertEqual(res["merged_live_rows"], 22)
        self.assertTrue(res["regression_gate_passed"])
        self.assertTrue(res["promoted"])
        self.assertTrue(os.path.exists(os.path.join(promote_dir, "random_forest.pkl")))
        self.assertTrue(os.path.exists(os.path.join(promote_dir, "xgboost_model.json")))

        # Verify regression gate blocks degraded candidate
        bad_candidate = {"live_test": {"Ensemble": {"f1": 70.0}}, "offline_60k_test": {"Ensemble": {"accuracy": 85.0}}}
        gate_ok, _ = m6.check_regression_gate(bad_candidate, baseline_report_path=baseline_json, max_drop=0.5)
        self.assertFalse(gate_ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
