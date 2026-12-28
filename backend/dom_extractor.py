"""
dom_extractor.py — M2 DOM / HTML Structural Feature Extraction (Zero Extra Deps)

Extracts 8 privacy-preserving structural DOM/HTML features using Python stdlib
HTMLParser (never collects form input values, passwords, cookies, or body text):
  1. DOM_Form_Count
  2. DOM_Password_Input_Count
  3. DOM_Hidden_Input_Count
  4. DOM_Iframe_Count
  5. DOM_External_Form_Action
  6. DOM_External_Resource_Ratio
  7. DOM_Favicon_Mismatch
  8. DOM_Title_Brand_Mismatch
"""

from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlparse

import tldextract

from feature_extractor import (
    BRAND_KEYWORDS,
    M2_DOM_FEATURE_COLUMNS,
    default_m2_dom_features,
)

# Exclude generic English/short words from title-brand matching so legit news/product
# titles ("Live Updates", "Office Hours", "Bank Statement") do not false-trigger.
_GENERIC_BRAND_WORDS = {
    "x", "live", "mac", "windows", "office", "bob", "ups", "chase", "bank", "oracle", "aws",
}
_TITLE_BRANDS = [b for b in BRAND_KEYWORDS if len(b) >= 4 and b not in _GENERIC_BRAND_WORDS]
_BRAND_WORD_PATTERNS = {
    b: re.compile(rf"(?<![a-z0-9]){re.escape(b)}(?![a-z0-9])", re.IGNORECASE)
    for b in _TITLE_BRANDS
}


def _reg_domain(url_or_host: str) -> str:
    if not url_or_host:
        return ""
    candidate = url_or_host if "://" in url_or_host else f"https://{url_or_host}"
    ext = tldextract.extract(candidate)
    dom = ext.top_domain_under_public_suffix or ext.domain or urlparse(candidate).hostname or ""
    return dom.lower()


def _is_external_ref(ref: str, page_url: str, page_reg_domain: str) -> bool:
    if not ref:
        return False
    ref_s = ref.strip()
    if ref_s.startswith(("#", "data:", "javascript:", "mailto:", "tel:", "blob:")):
        return False
    resolved = urljoin(page_url, ref_s)
    parsed = urlparse(resolved)
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    target_dom = _reg_domain(resolved)
    return bool(target_dom and page_reg_domain and target_dom != page_reg_domain)


class _PhishGuardHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.form_count = 0
        self.password_inputs = 0
        self.hidden_inputs = 0
        self.iframe_count = 0
        self.form_actions: list[str] = []
        self.resource_refs: list[str] = []
        self.favicon_refs: list[str] = []
        self._svg_depth = 0
        self._in_title = False
        self._title_done = False
        self._title_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]):
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs if k}

        if t == "svg":
            self._svg_depth += 1
            return
        if t == "title" and self._svg_depth == 0 and not self._title_done:
            self._in_title = True
        elif t == "form":
            self.form_count += 1
            action = attr_map.get("action", "").strip()
            if action:
                self.form_actions.append(action)
        elif t == "input":
            itype = attr_map.get("type", "text").strip().lower()
            if itype == "password":
                self.password_inputs += 1
            elif itype == "hidden":
                self.hidden_inputs += 1
        elif t == "iframe":
            self.iframe_count += 1
        elif t in ("script", "img"):
            src = attr_map.get("src", "").strip()
            if src:
                self.resource_refs.append(src)
        elif t == "link":
            rel = attr_map.get("rel", "").lower()
            href = attr_map.get("href", "").strip()
            if href:
                if "icon" in rel:
                    self.favicon_refs.append(href)
                else:
                    self.resource_refs.append(href)

    def handle_endtag(self, tag: str):
        t = tag.lower()
        if t == "svg" and self._svg_depth > 0:
            self._svg_depth -= 1
        elif t == "title" and self._in_title:
            self._in_title = False
            if self._title_parts:
                self._title_done = True

    def handle_data(self, data: str):
        if self._in_title and len(self._title_parts) < 20:
            self._title_parts.append(data)

    @property
    def title_text(self) -> str:
        return " ".join(self._title_parts).strip()[:256]


def extract_dom_features_from_html(html: str, page_url: str) -> dict[str, float]:
    """
    Parse HTML string and compute the 8 structural M2 DOM features.
    Returns sentinel defaults (-1.0) only if html is None/empty.
    """
    if not html or not isinstance(html, str):
        return default_m2_dom_features()

    norm_page_url = page_url if "://" in page_url else f"https://{page_url}"
    page_reg_domain = _reg_domain(norm_page_url)

    parser = _PhishGuardHTMLParser()
    try:
        parser.feed(html[:524288])  # Cap parsing to 512 KB
        parser.close()
    except Exception:
        return default_m2_dom_features()

    ext_form_action = 1.0 if any(
        _is_external_ref(act, norm_page_url, page_reg_domain)
        for act in parser.form_actions
    ) else 0.0

    total_res = len(parser.resource_refs)
    if total_res > 0:
        ext_res = sum(
            1 for ref in parser.resource_refs
            if _is_external_ref(ref, norm_page_url, page_reg_domain)
        )
        ext_res_ratio = round(ext_res / total_res, 4)
    else:
        ext_res_ratio = 0.0

    page_stem = (tldextract.extract(norm_page_url).domain or "").lower()
    favicon_mismatch = 0.0
    if parser.favicon_refs:
        has_first_party_icon = False
        has_external_icon = False
        for fav in parser.favicon_refs:
            if not _is_external_ref(fav, norm_page_url, page_reg_domain):
                has_first_party_icon = True
                break
            fav_dom = _reg_domain(urljoin(norm_page_url, fav.strip()))
            if page_stem and len(page_stem) >= 4 and page_stem in fav_dom:
                has_first_party_icon = True
                break
            has_external_icon = True
        if has_external_icon and not has_first_party_icon:
            favicon_mismatch = 1.0

    title = parser.title_text.lower()
    host_lower = (urlparse(norm_page_url).hostname or "").lower()
    title_brand_mismatch = 0.0
    if title and page_reg_domain:
        for brand, pat in _BRAND_WORD_PATTERNS.items():
            if pat.search(title) and brand not in host_lower and brand not in page_reg_domain:
                title_brand_mismatch = 1.0
                break

    return {
        "DOM_Form_Count": float(min(parser.form_count, 50)),
        "DOM_Password_Input_Count": float(min(parser.password_inputs, 20)),
        "DOM_Hidden_Input_Count": float(min(parser.hidden_inputs, 100)),
        "DOM_Iframe_Count": float(min(parser.iframe_count, 50)),
        "DOM_External_Form_Action": ext_form_action,
        "DOM_External_Resource_Ratio": ext_res_ratio,
        "DOM_Favicon_Mismatch": favicon_mismatch,
        "DOM_Title_Brand_Mismatch": title_brand_mismatch,
    }


def sanitize_dom_features(raw: dict | None) -> dict[str, float]:
    """
    Validate and clamp client-supplied (Chrome extension) DOM structural counts
    into the authoritative 8 M2 feature keys.
    """
    out = default_m2_dom_features()
    if not isinstance(raw, dict):
        return out

    caps = {
        "DOM_Form_Count": (0.0, 50.0),
        "DOM_Password_Input_Count": (0.0, 20.0),
        "DOM_Hidden_Input_Count": (0.0, 100.0),
        "DOM_Iframe_Count": (0.0, 50.0),
        "DOM_External_Form_Action": (0.0, 1.0),
        "DOM_External_Resource_Ratio": (0.0, 1.0),
        "DOM_Favicon_Mismatch": (0.0, 1.0),
        "DOM_Title_Brand_Mismatch": (0.0, 1.0),
    }
    for col in M2_DOM_FEATURE_COLUMNS:
        val = raw.get(col)
        if val is None:
            continue
        try:
            num = float(val)
        except (TypeError, ValueError):
            continue
        if num < 0:
            out[col] = -1.0
        else:
            lo, hi = caps[col]
            out[col] = round(max(lo, min(hi, num)), 4)

    return out
