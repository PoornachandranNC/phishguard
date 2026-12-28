"""
feature_extractor.py
Exact replication of training-time feature extraction for PhishGuard v5.
Produces 56 features in exact order:
  - 36 lexical / structural / entropy features
  - 12 M3 (WHOIS/RDAP + DNS) and M4 (TLS Certificate) network intelligence features
  - 8 M2 (DOM / HTML structure) content intelligence features
"""

import re
import math
from collections import Counter
from urllib.parse import urlparse

import tldextract
import pandas as pd

# ---------------------------------------------------------------------------
# Authoritative feature order — must match X_train.columns exactly (48 features)
# ---------------------------------------------------------------------------
LEXICAL_FEATURE_COLUMNS = [
    "URL_Length",
    "Domain_Length",
    "Path_Length",
    "Query_Length",
    "Dot_Count",
    "Hyphen_Count",
    "Underscore_Count",
    "Slash_Count",
    "Digit_Count",
    "At_Count",
    "Question_Count",
    "Equal_Count",
    "Ampersand_Count",
    "Percent_Count",
    "Special_Character_Count",
    "Subdomain_Count",
    "URL_Depth",
    "IP_Present",
    "WWW_Present",
    "HTTPS_Present",
    "HTTP_Present",
    "DoubleSlash_Present",
    "Shortened_URL",
    "Suspicious_Keyword_Count",
    "Brand_Name_Present",
    "Digit_Ratio",
    "Special_Character_Ratio",
    "URL_Entropy",
    "Suspicious_TLD",
    "Hostname_Token_Count",
    "Average_Token_Length",
    "Longest_Token_Length",
    "Domain_Entropy",
    "Brand_Misuse_Score",
    "Max_Consecutive_Digits",
    "Max_Consecutive_Special_Characters",
]

M3_M4_FEATURE_COLUMNS = [
    "Domain_Age_Days",
    "Domain_Expiry_Days",
    "WHOIS_Registrar_Known",
    "DNS_TTL_Seconds",
    "DNS_IP_Count",
    "MX_Record_Present",
    "TLS_Valid",
    "TLS_Cert_Age_Days",
    "TLS_Days_Remaining",
    "TLS_Validity_Span_Days",
    "TLS_SAN_Count",
    "TLS_Wildcard_Cert",
]

M2_DOM_FEATURE_COLUMNS = [
    "DOM_Form_Count",
    "DOM_Password_Input_Count",
    "DOM_Hidden_Input_Count",
    "DOM_Iframe_Count",
    "DOM_External_Form_Action",
    "DOM_External_Resource_Ratio",
    "DOM_Favicon_Mismatch",
    "DOM_Title_Brand_Mismatch",
]

FEATURE_COLUMNS = LEXICAL_FEATURE_COLUMNS + M3_M4_FEATURE_COLUMNS + M2_DOM_FEATURE_COLUMNS

assert len(LEXICAL_FEATURE_COLUMNS) == 36, f"Expected 36 lexical features, got {len(LEXICAL_FEATURE_COLUMNS)}"
assert len(M3_M4_FEATURE_COLUMNS) == 12, f"Expected 12 M3+M4 features, got {len(M3_M4_FEATURE_COLUMNS)}"
assert len(M2_DOM_FEATURE_COLUMNS) == 8, f"Expected 8 M2 DOM features, got {len(M2_DOM_FEATURE_COLUMNS)}"
assert len(FEATURE_COLUMNS) == 56, f"Expected 56 features, got {len(FEATURE_COLUMNS)}"


def default_m3_m4_features() -> dict[str, float]:
    """Return sentinel (-1.0) defaults for all 12 M3+M4 features when unavailable/offline."""
    return {col: -1.0 for col in M3_M4_FEATURE_COLUMNS}


def default_m2_dom_features() -> dict[str, float]:
    """Return sentinel (-1.0) defaults for all 8 M2 DOM features when unavailable/offline."""
    return {col: -1.0 for col in M2_DOM_FEATURE_COLUMNS}

# ---------------------------------------------------------------------------
# Lists used during training (must not change)
# ---------------------------------------------------------------------------
SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "tiny.cc", "rebrand.ly", "shorturl.at",
    "rb.gy", "lnkd.in", "adf.ly", "soo.gd", "s2r.co", "v.gd",
    "cli.re", "shorte.st", "qr.ae", "tiny.one", "bl.ink",
    "tiny.ie", "short.io", "linktr.ee",
]

SUSPICIOUS_KEYWORDS = [
    "login", "logon", "signin", "signup", "verify", "verification", "secure",
    "security", "update", "account", "confirm", "password", "wallet", "bank",
    "payment", "invoice", "billing", "reward", "gift", "bonus", "claim", "prize",
    "win", "limited", "urgent", "alert", "suspended", "expired", "unlock",
    "authenticate", "otp", "reset", "recover", "support", "customer", "service",
    "identity", "credit", "debit",
]

BRAND_KEYWORDS = [
    "google", "gmail", "yahoo", "outlook", "hotmail",
    "microsoft", "office", "office365", "onedrive", "windows", "azure", "teams", "live",
    "apple", "icloud", "itunes", "mac",
    "facebook", "instagram", "whatsapp", "twitter", "x", "linkedin",
    "snapchat", "tiktok", "discord", "telegram",
    "amazon", "flipkart", "ebay", "aliexpress", "shopify",
    "paypal", "paytm", "phonepe", "gpay", "googlepay", "upi", "stripe", "visa", "mastercard",
    "bank", "hdfc", "icici", "sbi", "axis", "kotak", "canara",
    "unionbank", "pnb", "bob", "bankofamerica", "wellsfargo",
    "citibank", "chase", "hsbc",
    "github", "gitlab", "bitbucket", "dropbox", "adobe", "oracle",
    "aws", "amazonaws", "cloudflare",
    "netflix", "spotify",
    "fedex", "dhl", "ups",
    "binance", "coinbase", "metamask",
]

SUSPICIOUS_TLDS = [
    "xyz", "top", "click", "shop", "online", "site", "live", "club",
    "work", "loan", "gq", "tk", "ml", "cf", "ga", "pw",
    "buzz", "fit", "rest", "monster", "cam",
]


# ---------------------------------------------------------------------------
# Helper: normalise URL (add scheme if missing)
# ---------------------------------------------------------------------------
def _normalise(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        return "https://" + url
    return url


# ---------------------------------------------------------------------------
# Helper: Shannon entropy
# ---------------------------------------------------------------------------
def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


# ---------------------------------------------------------------------------
# Group 1: Length features (4 features)
# ---------------------------------------------------------------------------
def _length_features(url: str) -> dict:
    parsed = urlparse(url)
    return {
        "URL_Length": len(url),
        "Domain_Length": len(parsed.netloc),
        "Path_Length": len(parsed.path),
        "Query_Length": len(parsed.query),
    }


# ---------------------------------------------------------------------------
# Group 2: Character features (11 features)
# ---------------------------------------------------------------------------
def _character_features(url: str) -> dict:
    return {
        "Dot_Count": url.count("."),
        "Hyphen_Count": url.count("-"),
        "Underscore_Count": url.count("_"),
        "Slash_Count": url.count("/"),
        "Digit_Count": sum(c.isdigit() for c in url),
        "At_Count": url.count("@"),
        "Question_Count": url.count("?"),
        "Equal_Count": url.count("="),
        "Ampersand_Count": url.count("&"),
        "Percent_Count": url.count("%"),
        "Special_Character_Count": len(re.findall(r"[^A-Za-z0-9]", url)),
    }


# ---------------------------------------------------------------------------
# Group 3: Structure features (7 features)
# ---------------------------------------------------------------------------
def _structure_features(url: str) -> dict:
    parsed = urlparse(url)
    extracted = tldextract.extract(url)

    subdomain = extracted.subdomain
    subdomain_count = 0 if subdomain == "" else len(subdomain.split("."))
    url_depth = len([x for x in parsed.path.split("/") if x])
    ip_present = 1 if re.search(r"(\d{1,3}\.){3}\d{1,3}", parsed.netloc) else 0
    www_present = 1 if subdomain.startswith("www") else 0
    https_present = 1 if url.startswith("https://") else 0
    http_present = 1 if url.startswith("http://") else 0
    double_slash = 1 if "//" in parsed.path else 0

    return {
        "Subdomain_Count": subdomain_count,
        "URL_Depth": url_depth,
        "IP_Present": ip_present,
        "WWW_Present": www_present,
        "HTTPS_Present": https_present,
        "HTTP_Present": http_present,
        "DoubleSlash_Present": double_slash,
    }


# ---------------------------------------------------------------------------
# Group 4: Intelligence features (7 features)
# ---------------------------------------------------------------------------
def _intelligence_features(url: str) -> dict:
    url_lower = url.lower()
    shortened = int(any(site in url_lower for site in SHORTENERS))
    suspicious_count = sum(word in url_lower for word in SUSPICIOUS_KEYWORDS)
    brand_present = int(any(word in url_lower for word in BRAND_KEYWORDS))
    digit_ratio = sum(c.isdigit() for c in url) / len(url) if len(url) > 0 else 0
    special_ratio = len(re.findall(r"[^A-Za-z0-9]", url)) / len(url) if len(url) > 0 else 0
    url_entropy = _entropy(url)

    extracted = tldextract.extract(url)
    tld = extracted.suffix
    suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0

    return {
        "Shortened_URL": shortened,
        "Suspicious_Keyword_Count": suspicious_count,
        "Brand_Name_Present": brand_present,
        "Digit_Ratio": digit_ratio,
        "Special_Character_Ratio": special_ratio,
        "URL_Entropy": url_entropy,
        "Suspicious_TLD": suspicious_tld,
    }


# ---------------------------------------------------------------------------
# Group 5: Advanced features (7 features - Suspicious_Path_Depth removed)
# ---------------------------------------------------------------------------
def _advanced_features(url: str) -> dict:
    hostname = urlparse(url).hostname or ""
    hostname_lower = hostname.lower()

    # Token-based
    tokens = [t for t in re.split(r"[.\-]", hostname_lower) if t]
    hostname_token_count = len(tokens)
    average_token_length = (
        sum(len(t) for t in tokens) / len(tokens) if tokens else 0
    )
    longest_token_length = max((len(t) for t in tokens), default=0)

    # Domain entropy
    domain_part = tldextract.extract(url).domain.lower()
    domain_ent = round(_entropy(domain_part), 4) if domain_part else 0.0

    # Brand misuse score (advfeatures.py logic)
    brand_count = sum(1 for b in BRAND_KEYWORDS if b in hostname_lower)
    sus_count = sum(1 for k in SUSPICIOUS_KEYWORDS if k in hostname_lower)
    brand_misuse = (brand_count + sus_count) if (brand_count > 0 and sus_count > 0) else 0

    # Max consecutive digits
    digit_seqs = re.findall(r"\d+", url)
    max_consec_digits = max((len(s) for s in digit_seqs), default=0)

    # Max consecutive special characters
    special_seqs = re.findall(r"[^a-zA-Z0-9]+", url)
    max_consec_special = max((len(s) for s in special_seqs), default=0)

    return {
        "Hostname_Token_Count": hostname_token_count,
        "Average_Token_Length": average_token_length,
        "Longest_Token_Length": longest_token_length,
        "Domain_Entropy": domain_ent,
        "Brand_Misuse_Score": brand_misuse,
        "Max_Consecutive_Digits": max_consec_digits,
        "Max_Consecutive_Special_Characters": max_consec_special,
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def _normalize_url(url: str) -> str:
    """
    Protocol-Agnostic Lexical Normalization:
    Normalizes schemes and standard 'www.' prefixes so the ML model evaluates
    genuine structural, brand-misuse, and lexical fraud signals independently
    of transport protocol.
    - 'http://google.com' -> 'https://google.com'
    - 'www.google.com' -> 'https://google.com'
    - 'https://www.google.com' -> 'https://google.com'
    - 'http://paypal-fake.xyz/login' -> 'https://paypal-fake.xyz/login'
    """
    url = url.strip()
    for prefix in ("https://", "http://"):
        if url.startswith(prefix):
            url = url[len(prefix):]
            break

    if url.startswith("www."):
        url = url[4:]

    normalized = "https://" + url
    # Strip bare trailing '/' on root homepages (e.g. https://google.com/ -> https://google.com)
    # because browser tabs always append '/' while root training URLs omitted it.
    parsed = urlparse(normalized)
    if parsed.path == "/" and not parsed.query and not parsed.fragment and normalized.endswith("/"):
        normalized = normalized[:-1]

    return normalized


def extract_features(
    url: str,
    network_features: dict | None = None,
    dom_features: dict | None = None,
) -> pd.DataFrame:
    """
    Extract all 56 features (36 lexical + 12 M3/M4 WHOIS, DNS & TLS + 8 M2 DOM/HTML) from a URL.
    If network_features or dom_features is None, their columns default to -1.0 sentinel values.
    Returns a single-row pd.DataFrame with columns in FEATURE_COLUMNS order.
    """
    if not url or not isinstance(url, str):
        raise ValueError("URL must be a non-empty string.")

    url_normalized = _normalize_url(url)

    features: dict = {}
    features.update(_length_features(url_normalized))
    features.update(_character_features(url_normalized))
    features.update(_structure_features(url_normalized))
    features.update(_intelligence_features(url_normalized))
    features.update(_advanced_features(url_normalized))

    net_defaults = default_m3_m4_features()
    if network_features:
        for col in M3_M4_FEATURE_COLUMNS:
            val = network_features.get(col)
            if val is not None:
                try:
                    net_defaults[col] = float(val)
                except (TypeError, ValueError):
                    pass
    features.update(net_defaults)

    dom_defaults = default_m2_dom_features()
    if dom_features:
        for col in M2_DOM_FEATURE_COLUMNS:
            val = dom_features.get(col)
            if val is not None:
                try:
                    dom_defaults[col] = float(val)
                except (TypeError, ValueError):
                    pass
    features.update(dom_defaults)

    # Build DataFrame in exact training column order
    X = pd.DataFrame([features], columns=FEATURE_COLUMNS)

    # Safety assertion — must never produce wrong columns
    if list(X.columns) != FEATURE_COLUMNS:
        missing = set(FEATURE_COLUMNS) - set(X.columns)
        extra = set(X.columns) - set(FEATURE_COLUMNS)
        raise ValueError(
            f"Feature column mismatch.\n"
            f"  Missing: {missing}\n"
            f"  Extra:   {extra}"
        )

    return X
