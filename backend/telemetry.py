"""
telemetry.py — Structured JSON logging, Prometheus /metrics, and A1–A3 Analytics
store for PhishGuard.
"""

from collections import Counter, defaultdict, deque
import csv
import io
import json
import os
import threading
import time
from urllib.parse import urlparse


def log_event(event: str, **fields) -> None:
    """Emit a structured JSON log line (or compact text line in non-json mode)."""
    payload = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": event,
        **fields,
    }
    if os.environ.get("LOG_FORMAT", "json").lower() == "json":
        print(json.dumps(payload, default=str), flush=True)
    else:
        extras = " ".join(f"{k}={v}" for k, v in fields.items())
        print(f"[{event}] {extras}", flush=True)


def _extract_domain(url: str) -> str:
    candidate = url if "://" in url else f"https://{url}"
    try:
        return (urlparse(candidate).hostname or "").lower()
    except Exception:
        return ""


class MetricsTracker:
    """Thread-safe metrics, scan history, and threat-feed aggregator."""

    def __init__(self, log_dir: str, max_recent: int = 500):
        self._lock = threading.Lock()
        self._log_dir = log_dir
        self._max_recent = max_recent

        self.start_time = time.time()
        self.requests_total: Counter = Counter()  # (method, path, status)
        self.predictions_total: Counter = Counter()  # legitimate | phishing | cache_hits | cache_misses | ssrf_blocked | errors
        self.latency_count = 0
        self.latency_sum_ms = 0.0
        self.latency_max_ms = 0.0

        self.recent_scans: deque = deque(maxlen=max_recent)
        self.phishing_domains: Counter = Counter()
        self.daily_buckets: dict = defaultdict(lambda: {"total": 0, "phishing": 0, "legitimate": 0})
        self.hourly_buckets: dict = defaultdict(lambda: {"total": 0, "phishing": 0, "legitimate": 0})

        self._hydrate_from_disk()

    @property
    def scan_log_path(self) -> str:
        override = os.environ.get("SCAN_LOG_PATH")
        if override:
            return override
        return os.path.join(self._log_dir, "scan_events.jsonl")

    @property
    def feedback_log_path(self) -> str:
        return os.environ.get("FEEDBACK_LOG_PATH") or os.path.join(self._log_dir, "feedback_log.jsonl")

    def set_log_dir(self, log_dir: str) -> None:
        with self._lock:
            self._log_dir = log_dir

    def _hydrate_from_disk(self) -> None:
        path = self.scan_log_path
        if not os.path.exists(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()[-self._max_recent :]
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                entry = json.loads(line)
                self._ingest_scan_unlocked(entry, persist=False)
        except Exception as exc:
            log_event("telemetry_hydrate_error", error=str(exc))

    def _ingest_scan_unlocked(self, entry: dict, persist: bool = True) -> None:
        is_phishing = entry.get("prediction_class") == 1
        key = "phishing" if is_phishing else "legitimate"
        self.predictions_total[key] += 1
        if entry.get("cached"):
            self.predictions_total["cache_hits"] += 1
        else:
            self.predictions_total["cache_misses"] += 1

        ts_str = entry.get("ts") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        day_key = ts_str[:10]
        hour_key = ts_str[:13] + ":00"
        self.daily_buckets[day_key]["total"] += 1
        self.daily_buckets[day_key][key] += 1
        self.hourly_buckets[hour_key]["total"] += 1
        self.hourly_buckets[hour_key][key] += 1

        domain = entry.get("domain") or _extract_domain(entry.get("url", ""))
        if is_phishing and domain:
            self.phishing_domains[domain] += 1

        self.recent_scans.appendleft(entry)

        if persist:
            try:
                log_path = self.scan_log_path
                os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
                with open(log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry) + "\n")
            except Exception as exc:
                log_event("scan_log_write_error", error=str(exc))

    def record_http_request(self, method: str, path: str, status: int, duration_ms: float) -> None:
        with self._lock:
            self.requests_total[(method, path, str(status))] += 1
            self.latency_count += 1
            self.latency_sum_ms += duration_ms
            if duration_ms > self.latency_max_ms:
                self.latency_max_ms = duration_ms

    def record_ssrf_block(self) -> None:
        with self._lock:
            self.predictions_total["ssrf_blocked"] += 1

    def record_error(self) -> None:
        with self._lock:
            self.predictions_total["errors"] += 1

    def record_scan(self, result: dict, cached: bool, persist: bool = True) -> None:
        url = result.get("url", "")
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "url": url,
            "domain": _extract_domain(url),
            "prediction": result.get("prediction"),
            "prediction_class": result.get("prediction_class"),
            "confidence": result.get("confidence"),
            "phishing_probability": result.get("phishing_probability"),
            "protocol_security": result.get("protocol_security"),
            "inference_ms": result.get("inference_ms"),
            "cached": cached,
        }
        with self._lock:
            self._ingest_scan_unlocked(entry, persist=persist)

    def _count_feedback(self) -> int:
        path = self.feedback_log_path
        if not os.path.exists(path):
            return 0
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return sum(1 for ln in fh if ln.strip())
        except Exception:
            return 0

    def metrics_snapshot(self) -> dict:
        with self._lock:
            avg_ms = (self.latency_sum_ms / self.latency_count) if self.latency_count else 0.0
            by_route = {
                f"{m} {p} [{s}]": c for (m, p, s), c in self.requests_total.items()
            }
            return {
                "uptime_seconds": round(time.time() - self.start_time, 1),
                "requests_total": sum(self.requests_total.values()),
                "requests_by_route": by_route,
                "predictions": dict(self.predictions_total),
                "latency_ms": {
                    "count": self.latency_count,
                    "avg": round(avg_ms, 2),
                    "max": round(self.latency_max_ms, 2),
                },
                "feedback_reports_total": self._count_feedback(),
            }

    def to_prometheus(self) -> str:
        snap = self.metrics_snapshot()
        preds = snap["predictions"]
        lines = [
            "# HELP phishguard_uptime_seconds Process uptime in seconds",
            "# TYPE phishguard_uptime_seconds gauge",
            f"phishguard_uptime_seconds {snap['uptime_seconds']}",
            "# HELP phishguard_requests_total Total HTTP requests handled",
            "# TYPE phishguard_requests_total counter",
            f"phishguard_requests_total {snap['requests_total']}",
            "# HELP phishguard_predictions_total Total URL predictions by outcome",
            "# TYPE phishguard_predictions_total counter",
            f'phishguard_predictions_total{{outcome="legitimate"}} {preds.get("legitimate", 0)}',
            f'phishguard_predictions_total{{outcome="phishing"}} {preds.get("phishing", 0)}',
            f'phishguard_predictions_total{{outcome="ssrf_blocked"}} {preds.get("ssrf_blocked", 0)}',
            f'phishguard_predictions_total{{outcome="errors"}} {preds.get("errors", 0)}',
            "# HELP phishguard_cache_events_total Prediction cache hits and misses",
            "# TYPE phishguard_cache_events_total counter",
            f'phishguard_cache_events_total{{result="hit"}} {preds.get("cache_hits", 0)}',
            f'phishguard_cache_events_total{{result="miss"}} {preds.get("cache_misses", 0)}',
            "# HELP phishguard_http_latency_ms_avg Average HTTP request latency in milliseconds",
            "# TYPE phishguard_http_latency_ms_avg gauge",
            f"phishguard_http_latency_ms_avg {snap['latency_ms']['avg']}",
            "# HELP phishguard_feedback_reports_total Total user feedback submissions",
            "# TYPE phishguard_feedback_reports_total counter",
            f"phishguard_feedback_reports_total {snap['feedback_reports_total']}",
        ]
        return "\n".join(lines) + "\n"

    def analytics_summary(self, granularity: str = "hour") -> dict:
        with self._lock:
            phishing = self.predictions_total.get("phishing", 0)
            legitimate = self.predictions_total.get("legitimate", 0)
            total_scans = phishing + legitimate
            hits = self.predictions_total.get("cache_hits", 0)
            misses = self.predictions_total.get("cache_misses", 0)
            total_cache = hits + misses

            avg_ms = (self.latency_sum_ms / self.latency_count) if self.latency_count else 0.0
            buckets_src = self.daily_buckets if granularity == "day" else self.hourly_buckets
            trends = [
                {"bucket": k, **v}
                for k, v in sorted(buckets_src.items())[-24:]
            ]

            top_domains = [
                {"domain": dom, "count": cnt}
                for dom, cnt in self.phishing_domains.most_common(10)
            ]

            recent_flagged = [
                {
                    "ts": s["ts"],
                    "url": s["url"],
                    "domain": s["domain"],
                    "confidence": s["confidence"],
                    "phishing_probability": s["phishing_probability"],
                    "protocol_security": s["protocol_security"],
                }
                for s in self.recent_scans
                if s.get("prediction_class") == 1
            ][:20]

            return {
                "total_scans": total_scans,
                "phishing_detected": phishing,
                "legitimate_detected": legitimate,
                "detection_rate_pct": round((phishing / total_scans) * 100, 2) if total_scans else 0.0,
                "cache_hits": hits,
                "cache_misses": misses,
                "cache_hit_rate_pct": round((hits / total_cache) * 100, 2) if total_cache else 0.0,
                "ssrf_blocked_total": self.predictions_total.get("ssrf_blocked", 0),
                "avg_latency_ms": round(avg_ms, 2),
                "feedback_total": self._count_feedback(),
                "verdict_distribution": [
                    {"label": "Phishing", "count": phishing},
                    {"label": "Legitimate", "count": legitimate},
                ],
                "top_phishing_domains": top_domains,
                "trends": trends,
                "recent_flagged": recent_flagged,
            }

    def threat_feed(self, fmt: str = "json", limit: int = 100):
        with self._lock:
            flagged = [
                {
                    "ts": s["ts"],
                    "url": s["url"],
                    "domain": s["domain"],
                    "confidence": s["confidence"],
                    "phishing_probability": s["phishing_probability"],
                    "protocol_security": s["protocol_security"],
                }
                for s in self.recent_scans
                if s.get("prediction_class") == 1
            ][:limit]

        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.DictWriter(
                buf,
                fieldnames=["ts", "url", "domain", "confidence", "phishing_probability", "protocol_security"],
            )
            writer.writeheader()
            writer.writerows(flagged)
            return buf.getvalue()

        return {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "count": len(flagged),
            "threats": flagged,
        }

    def record_feedback(self, entry: dict, redis_client=None) -> None:
        """Persist user feedback to feedback_log.jsonl and optional Redis list."""
        line = json.dumps(entry)
        with self._lock:
            path = self.feedback_log_path
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")

        if redis_client is not None:
            try:
                redis_client.lpush("phishguard:feedback_log", line)
                redis_client.ltrim("phishguard:feedback_log", 0, 4999)
            except Exception as exc:
                log_event("feedback_redis_write_error", error=str(exc))

    def feedback_feed(self, fmt: str = "json", limit: int = 500, redis_client=None):
        """Return recent user feedback entries for M6 retraining in json, jsonl, or csv."""
        entries: list[dict] = []

        if redis_client is not None:
            try:
                raw_items = redis_client.lrange("phishguard:feedback_log", 0, max(0, limit - 1))
                for raw in raw_items or []:
                    try:
                        entries.append(json.loads(raw))
                    except Exception:
                        continue
            except Exception as exc:
                log_event("feedback_redis_read_error", error=str(exc))

        if not entries:
            with self._lock:
                path = self.feedback_log_path
                if os.path.exists(path):
                    try:
                        with open(path, "r", encoding="utf-8") as fh:
                            lines = [ln.strip() for ln in fh if ln.strip()][-limit:]
                        for ln in reversed(lines):
                            try:
                                entries.append(json.loads(ln))
                            except Exception:
                                continue
                    except Exception as exc:
                        log_event("feedback_read_error", error=str(exc))

        fmt_lower = fmt.lower()
        if fmt_lower == "jsonl":
            return "\n".join(json.dumps(e) for e in entries) + ("\n" if entries else "")

        if fmt_lower == "csv":
            buf = io.StringIO()
            writer = csv.DictWriter(
                buf,
                fieldnames=["ts", "url", "reported_label", "model_prediction", "ip"],
                extrasaction="ignore",
            )
            writer.writeheader()
            writer.writerows(entries)
            return buf.getvalue()

        return {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "count": len(entries),
            "feedback": entries,
        }
