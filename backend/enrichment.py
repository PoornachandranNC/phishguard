"""
enrichment.py — B3 Async Enrichment + M3/M4 ML Features (RDAP/WHOIS, DoH DNS, TLS)
+ S1 Google Safe Browsing + S2 VirusTotal.

All external checks run concurrently via asyncio and degrade gracefully with
strict timeouts and sentinel (-1.0) defaults so /predict never hangs when
offline or when an upstream registry/API is unreachable.
"""

import asyncio
import base64
from collections import OrderedDict
from datetime import datetime, timezone
import ipaddress
import os
import socket
import ssl
import threading
import time
from urllib.parse import urljoin, urlparse

import httpx
import tldextract

from dom_extractor import extract_dom_features_from_html, sanitize_dom_features
from feature_extractor import M3_M4_FEATURE_COLUMNS, default_m2_dom_features, default_m3_m4_features

_TIMEOUT_SECS = float(os.environ.get("ENRICHMENT_TIMEOUT_S", "2.0"))
_DOM_TIMEOUT_SECS = float(os.environ.get("DOM_FETCH_TIMEOUT_S", "2.5"))
_MAX_DOM_BYTES = 512 * 1024
_DOMAIN_INTEL_TTL_S = int(os.environ.get("DOMAIN_INTEL_CACHE_TTL_S", "21600"))
_DOMAIN_INTEL_MAX = 2048

_RESTRICTED_DOM_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
]
_BLOCKED_DOM_HOSTS = {"localhost", "metadata.google.internal", "169.254.169.254"}

# Direct authoritative RDAP bases for the most common TLDs so we rarely hit
# shared rdap.org proxy rate limits during live scans.
_DEFAULT_RDAP_SERVERS: dict[str, str] = {
    "com": "https://rdap.verisign.com/com/v1",
    "net": "https://rdap.verisign.com/net/v1",
    "org": "https://rdap.publicinterestregistry.org/rdap",
    "info": "https://rdap.identitydigital.services/rdap",
    "biz": "https://rdap.nic.biz",
    "xyz": "https://rdap.centralnic.com/xyz",
    "top": "https://rdap.zdnsgtld.com/top",
    "click": "https://rdap.registry.click/rdap",
    "online": "https://rdap.radix.host/rdap",
    "site": "https://rdap.radix.host/rdap",
    "shop": "https://rdap.gmoregistry.net/rdap",
    "live": "https://rdap.identitydigital.services/rdap",
    "club": "https://rdap.nic.club",
    "app": "https://pubapi.registry.google/rdap",
    "dev": "https://pubapi.registry.google/rdap",
    "page": "https://pubapi.registry.google/rdap",
    "cloud": "https://rdap.registry.cloud/rdap",
    "cfd": "https://rdap.centralnic.com/cfd",
    "sbs": "https://rdap.centralnic.com/sbs",
    "icu": "https://rdap.centralnic.com/icu",
    "gov": "https://rdap.nic.gov/rdap",
    "in": "https://rdap.nixiregistry.in/rdap",
    "uk": "https://rdap.nominet.uk/uk",
    "ca": "https://rdap.ca.fury.ca/rdap",
    "au": "https://rdap.audns.net.au/rdap",
    "fr": "https://rdap.nic.fr",
}

_domain_intel_cache: OrderedDict[str, tuple[dict, float]] = OrderedDict()
_domain_intel_lock = threading.Lock()
_TLS_SSL_CONTEXT: ssl.SSLContext | None = None


def _get_ssl_context() -> ssl.SSLContext:
    global _TLS_SSL_CONTEXT
    if _TLS_SSL_CONTEXT is None:
        _TLS_SSL_CONTEXT = ssl.create_default_context()
    return _TLS_SSL_CONTEXT


def _domain_cache_get(key: str) -> dict | None:
    now = time.time()
    with _domain_intel_lock:
        item = _domain_intel_cache.get(key)
        if not item:
            return None
        val, exp = item
        if now > exp:
            del _domain_intel_cache[key]
            return None
        _domain_intel_cache.move_to_end(key)
        return dict(val)


def _domain_cache_set(key: str, val: dict) -> None:
    with _domain_intel_lock:
        if key in _domain_intel_cache:
            _domain_intel_cache.move_to_end(key)
        _domain_intel_cache[key] = (dict(val), time.time() + _DOMAIN_INTEL_TTL_S)
        if len(_domain_intel_cache) > _DOMAIN_INTEL_MAX:
            _domain_intel_cache.popitem(last=False)


def _normalize_http_url(url: str) -> str:
    candidate = url.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    return candidate


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip()
    if val.endswith("Z"):
        val = val[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _parse_rdap_payload(payload: dict) -> dict[str, float]:
    """Extract M3 WHOIS/RDAP features from an RDAP domain JSON response."""
    out = {
        "Domain_Age_Days": -1.0,
        "Domain_Expiry_Days": -1.0,
        "WHOIS_Registrar_Known": -1.0,
    }
    if not isinstance(payload, dict):
        return out

    now = datetime.now(timezone.utc)
    for ev in payload.get("events", []) or []:
        action = str(ev.get("eventAction", "")).lower()
        dt = _parse_iso_dt(ev.get("eventDate"))
        if dt is None:
            continue
        if action == "registration":
            out["Domain_Age_Days"] = round(max(0.0, (now - dt).total_seconds() / 86400.0), 2)
        elif action == "expiration":
            out["Domain_Expiry_Days"] = round(max(-365.0, (dt - now).total_seconds() / 86400.0), 2)

    entities = payload.get("entities", []) or []
    registrar_found = False
    for ent in entities:
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            registrar_found = True
            break
    if entities or out["Domain_Age_Days"] >= 0:
        out["WHOIS_Registrar_Known"] = 1.0 if registrar_found else 0.0

    return out


async def _check_rdap_whois(
    reg_domain: str,
    tld: str,
    client: httpx.AsyncClient,
    rdap_tld_map: dict[str, str] | None = None,
) -> dict[str, float]:
    """M3: Non-blocking RDAP lookup with per-domain LRU caching."""
    defaults = {
        "Domain_Age_Days": -1.0,
        "Domain_Expiry_Days": -1.0,
        "WHOIS_Registrar_Known": -1.0,
    }
    if os.environ.get("ENRICHMENT_LIVE_NET", "1") == "0" or not reg_domain:
        return defaults

    cached = _domain_cache_get(f"rdap:{reg_domain}")
    if cached is not None:
        return cached

    tld_lookup = rdap_tld_map if rdap_tld_map is not None else _DEFAULT_RDAP_SERVERS
    base = tld_lookup.get(tld.lower())
    candidates = []
    if base:
        candidates.append(f"{base.rstrip('/')}/domain/{reg_domain}")
    candidates.append(f"https://rdap.org/domain/{reg_domain}")

    for endpoint in candidates:
        try:
            res = await client.get(endpoint, timeout=_TIMEOUT_SECS, follow_redirects=True)
            if res.status_code == 200:
                parsed = _parse_rdap_payload(res.json())
                if parsed["Domain_Age_Days"] >= 0 or parsed["WHOIS_Registrar_Known"] >= 0:
                    _domain_cache_set(f"rdap:{reg_domain}", parsed)
                    return parsed
        except Exception:
            continue

    return defaults


async def _check_doh_dns(hostname: str, client: httpx.AsyncClient) -> dict:
    """M3: Non-blocking DNS-over-HTTPS query for A records (IPs + TTL) and MX presence."""
    out = {
        "status": "unresolved",
        "resolved_ips": [],
        "DNS_TTL_Seconds": -1.0,
        "DNS_IP_Count": -1.0,
        "MX_Record_Present": -1.0,
    }
    if os.environ.get("ENRICHMENT_LIVE_NET", "1") == "0" or not hostname:
        out["status"] = "skipped"
        return out

    cached = _domain_cache_get(f"doh:{hostname}")
    if cached is not None:
        return cached

    async def _query(rtype: str) -> dict | None:
        endpoints = [
            (f"https://cloudflare-dns.com/dns-query?name={hostname}&type={rtype}", {"Accept": "application/dns-json"}),
            (f"https://dns.google/resolve?name={hostname}&type={rtype}", {}),
        ]
        # Alternate primary resolver to spread load evenly
        if hash(hostname + rtype) & 1:
            endpoints.reverse()
        for url, hdrs in endpoints:
            try:
                r = await client.get(url, headers=hdrs, timeout=_TIMEOUT_SECS)
                if r.status_code == 200:
                    return r.json()
            except Exception:
                continue
        return None

    res_a, res_mx = await asyncio.gather(_query("A"), _query("MX"))

    if res_a is not None:
        dns_status_code = res_a.get("Status")
        answers = res_a.get("Answer") or []
        a_ips = [str(a.get("data")) for a in answers if a.get("type") == 1 and a.get("data")]
        ttls = [float(a["TTL"]) for a in answers if a.get("type") == 1 and a.get("TTL") is not None]
        if a_ips:
            out["status"] = "resolved"
            out["resolved_ips"] = a_ips[:5]
            out["DNS_IP_Count"] = float(min(len(set(a_ips)), 20))
            if ttls:
                out["DNS_TTL_Seconds"] = round(min(ttls), 2)
        elif dns_status_code in (0, 3):  # NOERROR without A, or NXDOMAIN
            out["DNS_IP_Count"] = 0.0

    # Socket fallback for IP resolution if DoH failed/empty
    if not out["resolved_ips"]:
        try:
            loop = asyncio.get_running_loop()
            infos = await asyncio.wait_for(
                loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM),
                timeout=_TIMEOUT_SECS,
            )
            seen = []
            for info in infos:
                ip = info[4][0]
                if ip not in seen:
                    seen.append(ip)
            if seen:
                out["status"] = "resolved"
                out["resolved_ips"] = seen[:5]
                out["DNS_IP_Count"] = float(min(len(seen), 20))
        except Exception:
            pass

    if res_mx is not None:
        mx_answers = res_mx.get("Answer") or []
        mx_hits = [a for a in mx_answers if a.get("type") == 15]
        if mx_hits:
            out["MX_Record_Present"] = 1.0
        elif res_mx.get("Status") in (0, 3):
            out["MX_Record_Present"] = 0.0

    if out["DNS_IP_Count"] >= 0:
        _domain_cache_set(f"doh:{hostname}", out)
    return out


async def _check_tls(parsed) -> dict:
    """M4: Non-blocking TLS certificate handshake & feature extraction."""
    tls_features = {
        "TLS_Valid": -1.0,
        "TLS_Cert_Age_Days": -1.0,
        "TLS_Days_Remaining": -1.0,
        "TLS_Validity_Span_Days": -1.0,
        "TLS_SAN_Count": -1.0,
        "TLS_Wildcard_Cert": -1.0,
    }
    if os.environ.get("ENRICHMENT_LIVE_NET", "1") == "0":
        return {"tls": None, "features": tls_features}

    hostname = parsed.hostname
    if not hostname:
        return {"tls": None, "features": tls_features}

    if parsed.scheme.lower() != "https":
        tls_features["TLS_Valid"] = 0.0
        return {"tls": {"valid": False, "scheme": parsed.scheme.lower()}, "features": tls_features}

    cached = _domain_cache_get(f"tls:{hostname}:{parsed.port or 443}")
    if cached is not None:
        return cached

    tls_info = None
    try:
        ctx = _get_ssl_context()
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
            now = datetime.now(timezone.utc)
            issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
            not_before = cert.get("notBefore")
            not_after = cert.get("notAfter")
            days_remaining = None
            cert_age_days = None
            validity_span_days = None

            nb_dt = None
            na_dt = None
            if not_before:
                nb_dt = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                cert_age_days = round(max(0.0, (now - nb_dt).total_seconds() / 86400.0), 2)
                tls_features["TLS_Cert_Age_Days"] = cert_age_days
            if not_after:
                na_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_remaining = round((na_dt - now).total_seconds() / 86400.0, 2)
                tls_features["TLS_Days_Remaining"] = days_remaining
            if nb_dt and na_dt:
                validity_span_days = round(max(0.0, (na_dt - nb_dt).total_seconds() / 86400.0), 2)
                tls_features["TLS_Validity_Span_Days"] = validity_span_days

            san_entries = cert.get("subjectAltName") or ()
            san_count = len(san_entries)
            is_wildcard = 1 if any(str(v).startswith("*.") for _, v in san_entries) else 0

            tls_features["TLS_Valid"] = 1.0
            tls_features["TLS_SAN_Count"] = float(san_count)
            tls_features["TLS_Wildcard_Cert"] = float(is_wildcard)

            tls_info = {
                "valid": True,
                "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName"),
                "days_remaining": int(days_remaining) if days_remaining is not None else None,
                "cert_age_days": int(cert_age_days) if cert_age_days is not None else None,
                "validity_span_days": int(validity_span_days) if validity_span_days is not None else None,
                "san_count": san_count,
                "wildcard": bool(is_wildcard),
            }
        else:
            tls_features["TLS_Valid"] = 0.0
            tls_info = {"valid": False}
    except Exception:
        tls_features["TLS_Valid"] = 0.0
        tls_info = {"valid": False}

    res = {"tls": tls_info, "features": tls_features}
    _domain_cache_set(f"tls:{hostname}:{parsed.port or 443}", res)
    return res


async def probe_m3_m4_async(
    url: str,
    client: httpx.AsyncClient,
    rdap_tld_map: dict[str, str] | None = None,
) -> dict:
    """
    Run M3 (RDAP/WHOIS + DoH DNS) and M4 (TLS Certificate) probes concurrently.
    Returns:
      {
        "dns_tls": {"status": ..., "resolved_ips": [...], "tls": ...},
        "m3_m4_features": {all 12 features defaulting to -1.0 when unavailable},
      }
    """
    features = default_m3_m4_features()
    if os.environ.get("ENRICHMENT_LIVE_NET", "1") == "0":
        return {
            "dns_tls": {"status": "skipped", "resolved_ips": [], "tls": None},
            "m3_m4_features": features,
        }

    norm = _normalize_http_url(url)
    parsed = urlparse(norm)
    hostname = parsed.hostname
    if not hostname:
        return {
            "dns_tls": {"status": "invalid_host", "resolved_ips": [], "tls": None},
            "m3_m4_features": features,
        }

    ext = tldextract.extract(norm)
    reg_domain = ext.top_domain_under_public_suffix or hostname
    tld = ext.suffix.split(".")[-1].lower() if ext.suffix else ""

    dns_res, tls_res, rdap_res = await asyncio.gather(
        _check_doh_dns(hostname, client),
        _check_tls(parsed),
        _check_rdap_whois(reg_domain, tld, client, rdap_tld_map=rdap_tld_map),
    )

    features.update(rdap_res)
    for k in ("DNS_TTL_Seconds", "DNS_IP_Count", "MX_Record_Present"):
        features[k] = float(dns_res[k])
    features.update(tls_res["features"])

    return {
        "dns_tls": {
            "status": dns_res["status"],
            "resolved_ips": dns_res["resolved_ips"],
            "tls": tls_res["tls"],
            "ttl_seconds": dns_res["DNS_TTL_Seconds"] if dns_res["DNS_TTL_Seconds"] >= 0 else None,
            "mx_present": None if dns_res["MX_Record_Present"] < 0 else bool(dns_res["MX_Record_Present"]),
            "domain_age_days": None if rdap_res["Domain_Age_Days"] < 0 else rdap_res["Domain_Age_Days"],
        },
        "m3_m4_features": features,
    }


async def _check_dns_and_tls(url: str) -> dict:
    """Backward-compatible wrapper preserving dns_tls response shape."""
    async with httpx.AsyncClient() as client:
        res = await probe_m3_m4_async(url, client)
    return res["dns_tls"]


async def _check_google_safe_browsing(url: str, client: httpx.AsyncClient) -> dict:
    """S1: Query Google Safe Browsing API v4 threatMatches:find."""
    api_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return {"configured": False, "status": "disabled", "matches": []}

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "phishguard", "clientVersion": "4.0.0"},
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


async def _is_public_fetch_target(url: str) -> bool:
    """SSRF guard for outbound HTML fetches and redirect targets."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    if not host or host in _BLOCKED_DOM_HOSTS:
        return False
    try:
        addr = ipaddress.ip_address(host)
        return not any(addr in net for net in _RESTRICTED_DOM_NETS)
    except ValueError:
        pass

    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
            timeout=_TIMEOUT_SECS,
        )
        for info in infos:
            addr = ipaddress.ip_address(info[4][0])
            if any(addr in net for net in _RESTRICTED_DOM_NETS):
                return False
        return bool(infos)
    except Exception:
        return False


async def fetch_dom_features_async(url: str, client: httpx.AsyncClient) -> dict[str, float]:
    """
    M2: Safely fetch HTML (SSRF-checked per redirect hop, capped at 512 KB) and
    extract the 8 structural DOM features. Returns -1.0 sentinels on skip/error.
    """
    if os.environ.get("ENRICHMENT_LIVE_NET", "1") == "0":
        return default_m2_dom_features()

    current_url = _normalize_http_url(url)
    cached = _domain_cache_get(f"dom:{current_url.lower()}")
    if cached is not None:
        return cached

    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; PhishGuard/5.0; +https://phishguard-phi-green.vercel.app)",
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
    }

    try:
        for _hop in range(3):
            if not await _is_public_fetch_target(current_url):
                return default_m2_dom_features()

            async with client.stream(
                "GET",
                current_url,
                headers=headers,
                timeout=_DOM_TIMEOUT_SECS,
                follow_redirects=False,
            ) as res:
                if res.status_code in (301, 302, 303, 307, 308):
                    loc = res.headers.get("location")
                    if not loc:
                        return default_m2_dom_features()
                    current_url = urljoin(current_url, loc)
                    continue

                if res.status_code >= 400:
                    return default_m2_dom_features()

                ctype = (res.headers.get("content-type") or "").lower()
                if ctype and ("html" not in ctype and "text/plain" not in ctype):
                    return default_m2_dom_features()

                chunks: list[bytes] = []
                total = 0
                async for chunk in res.aiter_bytes():
                    chunks.append(chunk)
                    total += len(chunk)
                    if total >= _MAX_DOM_BYTES:
                        break

                html_text = b"".join(chunks)[:_MAX_DOM_BYTES].decode("utf-8", errors="replace")
                feats = extract_dom_features_from_html(html_text, current_url)
                _domain_cache_set(f"dom:{_normalize_http_url(url).lower()}", feats)
                return feats
    except Exception:
        return default_m2_dom_features()

    return default_m2_dom_features()


async def enrich_url_async(
    url: str,
    fetch_dom: bool = True,
    supplied_dom_features: dict | None = None,
) -> dict:
    """
    Run M3/M4 probes (RDAP/WHOIS + DoH DNS + TLS), M2 DOM/HTML extraction (or use
    client-supplied DOM counts from Chrome extension), Google Safe Browsing (S1),
    and VirusTotal (S2) concurrently.
    """
    has_supplied_dom = isinstance(supplied_dom_features, dict) and any(
        supplied_dom_features.get(k) is not None and float(supplied_dom_features.get(k, -1)) >= 0
        for k in default_m2_dom_features()
    )

    async with httpx.AsyncClient() as client:
        tasks = [
            probe_m3_m4_async(url, client),
            _check_google_safe_browsing(url, client),
            _check_virustotal(url, client),
        ]
        if fetch_dom and not has_supplied_dom:
            tasks.append(fetch_dom_features_async(url, client))
            m34, gsb, vt, fetched_dom = await asyncio.gather(*tasks)
            dom_feats = fetched_dom
            dom_source = "server_fetch" if fetched_dom.get("DOM_Form_Count", -1.0) >= 0 else "unavailable"
        else:
            m34, gsb, vt = await asyncio.gather(*tasks)
            if has_supplied_dom:
                dom_feats = sanitize_dom_features(supplied_dom_features)
                dom_source = "extension"
            else:
                dom_feats = default_m2_dom_features()
                dom_source = "unavailable"

    external_flagged = (
        gsb.get("status") == "threat"
        or vt.get("status") == "malicious"
    )
    return {
        "dns_tls": m34["dns_tls"],
        "m3_m4_features": m34["m3_m4_features"],
        "dom_features": dom_feats,
        "dom_source": dom_source,
        "google_safe_browsing": gsb,
        "virustotal": vt,
        "external_threat_flagged": external_flagged,
    }


def enrich_url_sync(
    url: str,
    fetch_dom: bool = True,
    supplied_dom_features: dict | None = None,
) -> dict:
    """Sync wrapper for Flask routes."""
    return asyncio.run(
        enrich_url_async(
            url,
            fetch_dom=fetch_dom,
            supplied_dom_features=supplied_dom_features,
        )
    )
