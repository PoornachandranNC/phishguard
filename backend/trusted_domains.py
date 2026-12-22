"""
trusted_domains.py — High-reputation registrable domain & verified host guard.

Prevents false positives on legitimate websites whose long paths, UUIDs, OAuth
parameters, or clean SaaS hostnames trigger lexical ML heuristics (e.g.,
docs.google.com/document/..., accounts.google.com/..., chatgpt.com/c/...).

Safety invariants:
  - Never trusts URLs with '@' userinfo in netloc (e.g. google.com@evil.xyz).
  - Never trusts URLs with '//' path obfuscation.
  - Only trusts HTTPS (or bare domains without explicit 'http://').
  - Never blindly trusts multi-tenant PaaS root domains (e.g. vercel.app,
    onrender.com, github.io); only explicitly verified hostnames are listed in
    TRUSTED_HOSTNAMES.
  - Callers still skip override if external threat intel (Safe Browsing / VT)
    explicitly flags the URL.
"""

from urllib.parse import urlparse
import tldextract


# Exact verified registrable domains (domain + '.' + suffix via tldextract)
TRUSTED_REGISTERED_DOMAINS = frozenset({
    # Search, productivity & cloud ecosystems
    "google.com", "google.co.in", "google.co.uk", "googleapis.com",
    "googleusercontent.com", "gstatic.com", "gmail.com", "youtube.com",
    "youtu.be", "android.com", "chromium.org",
    "microsoft.com", "microsoftonline.com", "live.com", "outlook.com",
    "office.com", "office365.com", "azure.com", "bing.com", "msn.com",
    "apple.com", "icloud.com",
    # AI & Developer platforms
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
    "stackoverflow.com", "stackexchange.com", "python.org", "pypi.org",
    "npmjs.com", "nodejs.org", "docker.com", "huggingface.co",
    "openai.com", "chatgpt.com", "anthropic.com", "claude.ai",
    "vercel.com", "render.com", "netlify.com", "railway.app", "cloudflare.com",
    "aws.amazon.com", "amazon.com", "amazon.in", "amazon.co.uk",
    "digitalocean.com", "heroku.com", "oracle.com", "ibm.com",
    # Knowledge, media & social
    "wikipedia.org", "wikimedia.org", "wikidata.org", "mozilla.org",
    "w3.org", "ietf.org", "arxiv.org", "ieee.org", "acm.org", "springer.com",
    "sciencedirect.com", "researchgate.net", "medium.com", "substack.com",
    "reddit.com", "linkedin.com", "x.com", "twitter.com", "facebook.com",
    "instagram.com", "whatsapp.com", "discord.com", "slack.com", "zoom.us",
    "notion.so", "figma.com", "canva.com", "dropbox.com", "adobe.com",
    "netflix.com", "spotify.com", "twitch.tv",
    # Commerce & payments (exact owned domains only — spoofs like paypa1.com won't match)
    "paypal.com", "stripe.com", "razorpay.com", "visa.com", "mastercard.com",
    "flipkart.com", "ebay.com", "shopify.com",
    # Indian & major banking/public portals
    "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "kotak.com", "npci.org.in", "uidai.gov.in", "gov.in",
    "nic.in", "kongu.edu",
})

# Exact verified hostnames on shared/PaaS suffixes (never wildcard the suffix)
TRUSTED_HOSTNAMES = frozenset({
    "phishguard-phi-green.vercel.app",
    "phishguard-backend-pxqj.onrender.com",
    "chromewebstore.google.com",
})

# Suffixes inherently restricted to verified institutions
TRUSTED_SUFFIXES = frozenset({
    "gov", "gov.in", "gov.uk", "edu", "edu.in", "ac.in", "ac.uk",
})


def is_trusted_domain(url: str) -> tuple[bool, str]:
    """
    Return (True, matched_domain) if URL belongs to a verified trusted domain
    with no structural obfuscation; otherwise (False, "").
    """
    if not url or not isinstance(url, str):
        return False, ""

    raw = url.strip()
    if raw.lower().startswith("http://"):
        return False, ""

    candidate = raw if raw.lower().startswith("https://") else f"https://{raw}"
    try:
        parsed = urlparse(candidate)
    except Exception:
        return False, ""

    if parsed.scheme.lower() != "https":
        return False, ""

    # Block userinfo '@' spoofing (e.g. https://google.com@evil.xyz/login)
    if "@" in (parsed.netloc or ""):
        return False, ""

    # Block open-redirect '//' inside path
    if "//" in (parsed.path or ""):
        return False, ""

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        return False, ""

    if hostname in TRUSTED_HOSTNAMES:
        return True, hostname

    ext = tldextract.extract(candidate)
    suffix = (ext.suffix or "").lower()
    domain = (ext.domain or "").lower()
    registered = f"{domain}.{suffix}" if domain and suffix else ""

    if registered and registered in TRUSTED_REGISTERED_DOMAINS:
        return True, registered

    if suffix and suffix in TRUSTED_SUFFIXES and domain:
        return True, registered

    return False, ""
