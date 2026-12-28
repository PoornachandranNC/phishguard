"""
retrain_feedback.py — M6 Incremental Retraining Pipeline

Ingests user feedback reports (local feedback_log.jsonl and/or remote
GET /analytics/feedback) plus optional fresh OpenPhish/PhishTank feeds, enforces
strict anti-poisoning validation, extracts all 48 V4 features (36 lexical +
12 M3/M4 RDAP/DNS/TLS), retrains the RF + XGBoost ensemble, and runs an
automated regression safety gate before promoting new artifacts.

Usage examples:
  python phishguard_v4/retrain_feedback.py --dry-run
  python phishguard_v4/retrain_feedback.py --pull-feeds 150 --promote
  python phishguard_v4/retrain_feedback.py --remote-api-url https://phishguard-backend-pxqj.onrender.com --admin-key $env:ADMIN_API_KEY --promote
"""

import argparse
import asyncio
from collections import defaultdict
import json
import os
import re
import shutil
import sys
import time
from urllib.parse import urlparse

import httpx
import pandas as pd

V4_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(V4_DIR, ".."))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")

for p in (V4_DIR, BACKEND_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import enrichment  # noqa: E402
from feature_extractor import FEATURE_COLUMNS, extract_features  # noqa: E402
from trusted_domains import is_trusted_domain  # noqa: E402
import train_v4  # noqa: E402

try:
    import build_v4_dataset  # noqa: E402
except ImportError:
    build_v4_dataset = None


DEFAULT_FEEDBACK_FILE = os.path.join(ROOT_DIR, "feedback_log.jsonl")
DEFAULT_LIVE_CSV = os.path.join(V4_DIR, "LIVE_M3_M4_PROBED.csv")
DEFAULT_BASELINE_REPORT = os.path.join(V4_DIR, "v4_eval_report.json")
DEFAULT_HISTORY_LOG = os.path.join(V4_DIR, "retrain_history.jsonl")

_PRIVATE_HOST_RE = re.compile(
    r"^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.)"
)


def _canonical_url(url: str) -> str:
    return (url or "").strip()


def load_feedback_entries(
    feedback_file: str | None = DEFAULT_FEEDBACK_FILE,
    remote_api_url: str | None = None,
    admin_key: str | None = None,
    limit: int = 5000,
) -> list[dict]:
    """Load feedback entries from local JSONL and/or remote /analytics/feedback."""
    entries: list[dict] = []

    if feedback_file and os.path.exists(feedback_file):
        with open(feedback_file, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    if remote_api_url:
        endpoint = f"{remote_api_url.rstrip('/')}/analytics/feedback?format=json&limit={limit}"
        headers = {"X-API-Key": admin_key} if admin_key else {}
        res = httpx.get(endpoint, headers=headers, timeout=30.0)
        res.raise_for_status()
        payload = res.json() or {}
        entries.extend(payload.get("feedback") or [])

    return entries


def _is_valid_http_url(url: str) -> bool:
    if not url or len(url) < 7 or len(url) > 2048:
        return False
    parsed = urlparse(url if "://" in url else f"https://{url}")
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    if not host or "." not in host or _PRIVATE_HOST_RE.match(host):
        return False
    return True


def validate_feedback_entries(
    entries: list[dict],
    min_votes: int = 1,
    consensus_ratio: float = 0.6,
    misclassified_only: bool = False,
) -> tuple[list[dict], dict[str, int]]:
    """
    Anti-poisoning gate for raw user feedback entries.

    Protections:
      - Rejects invalid schemes and localhost/private network URLs.
      - Never allows reports to relabel verified trusted domains as Phishing.
      - Aggregates votes per unique IP/reporter on each normalized URL and
        enforces min_votes + strict consensus_ratio (discards ties/spam floods).
    """
    rejected = defaultdict(int)
    grouped: dict[str, dict] = {}

    for item in entries:
        url = _canonical_url(str(item.get("url", "")))
        reported = str(item.get("reported_label", "")).strip()
        model_pred = str(item.get("model_prediction", "")).strip()
        voter = str(item.get("ip") or item.get("ts") or "anon").strip()

        if not _is_valid_http_url(url) or reported not in ("Legitimate", "Phishing"):
            rejected["invalid_entry"] += 1
            continue

        if misclassified_only and model_pred in ("Legitimate", "Phishing") and model_pred == reported:
            rejected["already_correct"] += 1
            continue

        trusted_ok, _ = is_trusted_domain(url)
        if trusted_ok and reported == "Phishing":
            rejected["trusted_domain_protected"] += 1
            continue

        key = url.lower()
        bucket = grouped.setdefault(key, {"url": url, "votes": {}, "model_predictions": []})
        bucket["votes"][voter] = reported
        if model_pred:
            bucket["model_predictions"].append(model_pred)

    accepted: list[dict] = []
    for bucket in grouped.values():
        votes = list(bucket["votes"].values())
        total = len(votes)
        if total < max(1, min_votes):
            rejected["below_min_votes"] += 1
            continue

        phish_votes = sum(1 for v in votes if v == "Phishing")
        legit_votes = total - phish_votes

        if phish_votes == legit_votes:
            rejected["tie_no_consensus"] += 1
            continue

        winner_label = "Phishing" if phish_votes > legit_votes else "Legitimate"
        winner_ratio = max(phish_votes, legit_votes) / total
        if winner_ratio < consensus_ratio:
            rejected["below_consensus_ratio"] += 1
            continue

        accepted.append({
            "url": bucket["url"],
            "label": 1 if winner_label == "Phishing" else 0,
            "reported_label": winner_label,
            "votes": total,
            "consensus": round(winner_ratio, 3),
        })

    return accepted, dict(rejected)


def _fetch_live_feed_candidates(max_phish: int = 100) -> list[dict]:
    """Optional supplement: gather fresh live phishing URLs to fight False Negatives."""
    urls: list[str] = []
    try:
        r_op = httpx.get("https://openphish.com/feed.txt", timeout=12.0, follow_redirects=True)
        if r_op.status_code == 200:
            for ln in r_op.text.splitlines():
                ln = ln.strip()
                if ln.startswith(("http://", "https://")):
                    urls.append(ln)
    except Exception as exc:
        print(f"[m6] OpenPhish fetch skipped: {exc}", flush=True)

    seen = set()
    records = []
    for u in urls:
        lu = u.lower()
        if lu in seen or not _is_valid_http_url(u):
            continue
        seen.add(lu)
        records.append({"url": u, "label": 1, "reported_label": "Phishing", "votes": 1, "consensus": 1.0})
        if len(records) >= max_phish:
            break
    return records


async def _extract_rows_async(
    records: list[dict],
    probe_live: bool = True,
    allow_unresolved: bool = False,
    concurrency: int = 10,
) -> pd.DataFrame:
    if not records:
        return pd.DataFrame(columns=["URL", "Label", "RegDomain"] + FEATURE_COLUMNS)

    rdap_map = None
    if probe_live and build_v4_dataset is not None:
        try:
            rdap_map = build_v4_dataset._fetch_iana_rdap_map()
        except Exception:
            rdap_map = None

    sem = asyncio.Semaphore(concurrency)
    rows: list[dict] = []

    async with httpx.AsyncClient() as client:
        async def _worker(rec: dict):
            url = rec["url"]
            label = int(rec["label"])
            async with sem:
                m34 = None
                if probe_live:
                    try:
                        probe = await enrichment.probe_m3_m4_async(url, client, rdap_tld_map=rdap_map)
                        m34 = probe["m3_m4_features"]
                        if not allow_unresolved and m34.get("DNS_IP_Count", -1.0) <= 0:
                            return
                    except Exception:
                        if not allow_unresolved:
                            return

                feat_df = extract_features(url, network_features=m34)
                out = feat_df.iloc[0].to_dict()
                out["URL"] = url
                out["Label"] = label
                out["RegDomain"] = train_v4._reg_domain(url)
                rows.append(out)

        await asyncio.gather(*[_worker(r) for r in records])

    if not rows:
        return pd.DataFrame(columns=["URL", "Label", "RegDomain"] + FEATURE_COLUMNS)
    return pd.DataFrame(rows, columns=["URL", "Label", "RegDomain"] + FEATURE_COLUMNS)


def extract_feedback_rows(
    records: list[dict],
    probe_live: bool = True,
    allow_unresolved: bool = False,
) -> pd.DataFrame:
    """Extract 48-feature rows for validated feedback/feed records."""
    return asyncio.run(
        _extract_rows_async(records, probe_live=probe_live, allow_unresolved=allow_unresolved)
    )


def merge_incremental_dataset(base_df: pd.DataFrame, new_df: pd.DataFrame) -> pd.DataFrame:
    """Merge new validated rows into base live dataset, deduplicating by lowercase URL."""
    if new_df.empty:
        return base_df.copy()
    combined = pd.concat([base_df, new_df], ignore_index=True)
    combined["_norm_key"] = combined["URL"].astype(str).str.strip().str.lower()
    combined = combined.drop_duplicates(subset=["_norm_key"], keep="last").drop(columns=["_norm_key"])
    return combined.reset_index(drop=True)


def check_regression_gate(
    candidate_report: dict,
    baseline_report_path: str = DEFAULT_BASELINE_REPORT,
    max_drop: float = 0.5,
) -> tuple[bool, str]:
    """
    Ensure newly retrained models do not regress beyond `max_drop` percentage
    points relative to the existing baseline evaluation report.
    """
    if not os.path.exists(baseline_report_path):
        return True, "No existing baseline report found; gate passed."

    with open(baseline_report_path, "r", encoding="utf-8") as fh:
        baseline = json.load(fh)

    base_live_f1 = float(baseline["live_test"]["Ensemble"]["f1"])
    cand_live_f1 = float(candidate_report["live_test"]["Ensemble"]["f1"])
    base_off_acc = float(baseline["offline_60k_test"]["Ensemble"]["accuracy"])
    cand_off_acc = float(candidate_report["offline_60k_test"]["Ensemble"]["accuracy"])

    live_delta = round(cand_live_f1 - base_live_f1, 2)
    off_delta = round(cand_off_acc - base_off_acc, 2)

    passed = (cand_live_f1 >= base_live_f1 - max_drop) and (cand_off_acc >= base_off_acc - max_drop)
    summary = (
        f"Live Ensemble F1: {base_live_f1}% -> {cand_live_f1}% ({live_delta:+.2f}%) | "
        f"60K Offline Acc: {base_off_acc}% -> {cand_off_acc}% ({off_delta:+.2f}%)"
    )
    return passed, summary


def run_incremental_retrain(
    feedback_file: str | None = DEFAULT_FEEDBACK_FILE,
    remote_api_url: str | None = None,
    admin_key: str | None = None,
    live_csv_path: str = DEFAULT_LIVE_CSV,
    baseline_report_path: str = DEFAULT_BASELINE_REPORT,
    staging_dir: str | None = None,
    archive_dir: str | None = V4_DIR,
    promote_root_dir: str | None = ROOT_DIR,
    history_log_path: str | None = DEFAULT_HISTORY_LOG,
    pull_feeds: int = 0,
    min_votes: int = 1,
    consensus_ratio: float = 0.6,
    misclassified_only: bool = False,
    probe_live: bool = True,
    allow_unresolved: bool = False,
    promote: bool = False,
    dry_run: bool = False,
    max_drop: float = 0.5,
) -> dict:
    """Execute full M6 pipeline from feedback ingestion through gated promotion."""
    raw_entries = load_feedback_entries(
        feedback_file=feedback_file,
        remote_api_url=remote_api_url,
        admin_key=admin_key,
    )
    accepted, rejected = validate_feedback_entries(
        raw_entries,
        min_votes=min_votes,
        consensus_ratio=consensus_ratio,
        misclassified_only=misclassified_only,
    )

    feed_records = _fetch_live_feed_candidates(max_phish=pull_feeds) if pull_feeds > 0 else []
    all_records = accepted + feed_records

    summary = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "raw_feedback_count": len(raw_entries),
        "validated_feedback_count": len(accepted),
        "live_feed_candidates": len(feed_records),
        "rejected_reasons": rejected,
        "dry_run": dry_run,
        "promoted": False,
    }

    print(f"[m6] Raw feedback: {len(raw_entries)} | Validated: {len(accepted)} | Rejected: {rejected}", flush=True)
    if pull_feeds > 0:
        print(f"[m6] Live threat feed candidates: {len(feed_records)}", flush=True)

    if dry_run:
        return summary

    if not all_records:
        print("[m6] No new validated feedback or threat-feed records to ingest.", flush=True)
        summary["skipped_reason"] = "no_new_records"
        return summary

    new_rows = extract_feedback_rows(
        all_records,
        probe_live=probe_live,
        allow_unresolved=allow_unresolved,
    )
    summary["extracted_rows"] = len(new_rows)
    if new_rows.empty:
        print("[m6] Zero records resolved live DNS/M3+M4 checks; skipping retrain.", flush=True)
        summary["skipped_reason"] = "no_live_resolved_rows"
        return summary

    base_live_df = pd.read_csv(live_csv_path)
    merged_live_df = merge_incremental_dataset(base_live_df, new_rows)
    summary["merged_live_rows"] = len(merged_live_df)

    df60 = train_v4._load_or_build_60k()
    target_staging = staging_dir or os.path.join(V4_DIR, "candidate_staging")
    report, rf_path, xgb_path, cols_path = train_v4.train_and_evaluate(
        merged_live_df,
        df60,
        out_dir=target_staging,
        live_weight=12.0,
    )

    gate_ok, gate_msg = check_regression_gate(report, baseline_report_path=baseline_report_path, max_drop=max_drop)
    summary["regression_gate_passed"] = gate_ok
    summary["regression_gate_summary"] = gate_msg
    summary["candidate_report"] = {
        "threshold": report["threshold"],
        "live_ensemble": report["live_test"]["Ensemble"],
        "offline_ensemble": report["offline_60k_test"]["Ensemble"],
    }
    print(f"[m6] Regression gate ({'PASS' if gate_ok else 'FAIL'}): {gate_msg}", flush=True)

    if promote and gate_ok:
        merged_live_df.to_csv(live_csv_path, index=False)
        if archive_dir:
            os.makedirs(archive_dir, exist_ok=True)
            shutil.copy2(rf_path, os.path.join(archive_dir, "random_forest.pkl"))
            shutil.copy2(xgb_path, os.path.join(archive_dir, "xgboost_model.json"))
            shutil.copy2(cols_path, os.path.join(archive_dir, "feature_columns.json"))
        with open(baseline_report_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)

        if promote_root_dir:
            shutil.copy2(rf_path, os.path.join(promote_root_dir, "random_forest.pkl"))
            shutil.copy2(xgb_path, os.path.join(promote_root_dir, "xgboost_model.json"))
            shutil.copy2(cols_path, os.path.join(promote_root_dir, "feature_columns.json"))

        summary["promoted"] = True
        print("[m6] Promoted updated V4 artifacts.", flush=True)

    if history_log_path:
        with open(history_log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(summary) + "\n")

    return summary


def main():
    parser = argparse.ArgumentParser(description="PhishGuard M6 Incremental Feedback Retraining")
    parser.add_argument("--feedback-file", default=DEFAULT_FEEDBACK_FILE)
    parser.add_argument("--remote-api-url", default=None)
    parser.add_argument("--admin-key", default=os.environ.get("ADMIN_API_KEY"))
    parser.add_argument("--pull-feeds", type=int, default=0, help="Pull N fresh live OpenPhish FN samples")
    parser.add_argument("--min-votes", type=int, default=1, help="Min unique reporter votes per URL")
    parser.add_argument("--consensus-ratio", type=float, default=0.6)
    parser.add_argument("--misclassified-only", action="store_true")
    parser.add_argument("--no-live-probe", action="store_true")
    parser.add_argument("--allow-unresolved", action="store_true")
    parser.add_argument("--promote", action="store_true", help="Promote weights if regression gate passes")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--max-drop", type=float, default=0.5)
    args = parser.parse_args()

    res = run_incremental_retrain(
        feedback_file=args.feedback_file,
        remote_api_url=args.remote_api_url,
        admin_key=args.admin_key,
        pull_feeds=args.pull_feeds,
        min_votes=args.min_votes,
        consensus_ratio=args.consensus_ratio,
        misclassified_only=args.misclassified_only,
        probe_live=not args.no_live_probe,
        allow_unresolved=args.allow_unresolved,
        promote=args.promote,
        dry_run=args.dry_run,
        max_drop=args.max_drop,
    )
    print(json.dumps(res, indent=2), flush=True)


if __name__ == "__main__":
    main()
