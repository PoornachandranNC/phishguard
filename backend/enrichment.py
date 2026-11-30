"""
enrichment.py — B3 Async Enrichment + S1 Google Safe Browsing + S2 VirusTotal.

All external checks run concurrently via asyncio and degrade gracefully with
strict timeouts so /predict never hangs if an upstream API is unreachable or
no API keys are configured.
"""

import asyncio
import base64
from datetime import datetime, timezone
import os
import socket
import ssl
from urllib.parse import urlparse
import httpx


_TIMEOUT_SECS = float(os.environ.get("ENRICHMENT_TIMEOUT_S", "2.0"))


def _normalize_http_url(url: str) -> str:
    candidate = url.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    return candidate


async def _check_dns_and_tls(url: str) -> dict:
    """B3: Non-blocking DNS resolution and optional TLS certificate inspection."""
    if os.environ.get("ENRICHMENT_LIVE_NET", "1") == "0":
        return {"status": "skipped", "resolved_ips": [], "tls": None}

    parsed = urlparse(_normalize_http_url(url))
    hostname = parsed.hostname
    if not hostname:
        return {"status": "invalid_host", "resolved_ips": [], "tls": None}

    loop = asyncio.get_running_loop()
    resolved_ips: list[str] = []
    dns_status = "unresolved"
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM),
            timeout=_TIMEOUT_SECS,
        )
        seen = []
        for info in infos:
            ip = info[4][0]
            if ip not in seen:
                seen.append(ip)
        resolved_ips = seen[:5]
        if resolved_ips:
            dns_status = "resolved"
    except Exception:
        dns_status = "unresolved"

    tls_info = None
    if parsed.scheme.lower() == "https" and dns_status == "resolved":
        try:
            ctx = ssl.create_default_context()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, parsed.port or 443, ssl=ctx, server_hostname=hostname),
                timeout=_TIMEOUT_SECS,
            )
            ssl_obj = writer.get_extra_info("ssl_object")
            cert = ssl_obj.getpeercert() if ssl_obj else None
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            if cert:
                issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
                not_after = cert.get("notAfter")
                days_remaining = None
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_remaining = (exp_dt - datetime.now(timezone.utc)).days
                tls_info = {
                    "valid": True,
                    "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName"),
                    "days_remaining": days_remaining,
                }
        except Exception:
            tls_info = {"valid": False}

    return {
        "status": dns_status,
        "resolved_ips": resolved_ips,
        "tls": tls_info,
    }


async def _check_google_safe_browsing(url: str, client: httpx.AsyncClient) -> dict:
    """S1: Query Google Safe Browsing API v4 threatMatches:find."""
    api_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {"configured": False, "status": "disabled", "matches": []}

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "phishguard", "clientVersion": "3.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": _normalize_http_url(url)}],
        },
    }
    try:
        res = await client.post(endpoint, json=payload, timeout=_TIMEOUT_SECS)
        if res.status_code != 200:
            return {"configured": True, "status": "error", "http_status": res.status_code, "matches": []}
        body = res.json() or {}
        matches = body.get("matches", [])
        return {
            "configured": True,
            "status": "threat" if matches else "safe",
            "matches": [m.get("threatType") for m in matches if m.get("threatType")],
        }
    except Exception as exc:
        return {"configured": True, "status": "error", "error": str(exc), "matches": []}


async def _check_virustotal(url: str, client: httpx.AsyncClient) -> dict:
    """S2: Query VirusTotal API v3 URL report endpoint."""
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {"configured": False, "status": "disabled"}

    normalized = _normalize_http_url(url)
    url_id = base64.urlsafe_b64encode(normalized.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    try:
        res = await client.get(endpoint, headers={"x-apikey": api_key}, timeout=_TIMEOUT_SECS)
        if res.status_code == 404:
            return {"configured": True, "status": "unknown", "malicious": 0, "suspicious": 0, "harmless": 0}
        if res.status_code != 200:
            return {"configured": True, "status": "error", "http_status": res.status_code}
        attrs = (res.json() or {}).get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        status = "malicious" if malicious > 0 else ("suspicious" if suspicious > 0 else "clean")
        return {
            "configured": True,
            "status": status,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
        }
    except Exception as exc:
        return {"configured": True, "status": "error", "error": str(exc)}


async def enrich_url_async(url: str) -> dict:
    """
    Run DNS/TLS, Google Safe Browsing (S1), and VirusTotal (S2) concurrently.
    """
    async with httpx.AsyncClient() as client:
        dns_tls, gsb, vt = await asyncio.gather(
            _check_dns_and_tls(url),
            _check_google_safe_browsing(url, client),
            _check_virustotal(url, client),
        )

    external_flagged = (
        gsb.get("status") == "threat"
        or vt.get("status") == "malicious"
    )
    return {
        "dns_tls": dns_tls,
        "google_safe_browsing": gsb,
        "virustotal": vt,
        "external_threat_flagged": external_flagged,
    }


def enrich_url_sync(url: str) -> dict:
    """Sync wrapper for Flask routes."""
    return asyncio.run(enrich_url_async(url))
