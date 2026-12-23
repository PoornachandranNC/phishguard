"""
build_v4_dataset.py
Collects a balanced, zero-dead-domain-leakage dataset with real live M3 (RDAP/WHOIS + DNS)
and M4 (TLS Certificate) features alongside all 36 lexical features (48 features total).

Sources:
  - Live Phishing (Label=1): OpenPhish live feed + PhishTank online-valid feed
  - Live Legitimate (Label=0): Stratified sample of REALISTIC_60K.csv (Label=0) + modern web/SaaS/homepage URLs

Output:
  - phishguard_v4/LIVE_M3_M4_PROBED.csv (48 features + URL + Label + RegDomain)
"""

import asyncio
import bz2
from collections import defaultdict
import csv
import io
import os
import random
import sys
import time
from urllib.parse import urlparse

import httpx
import pandas as pd
import tldextract

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
sys.path.insert(0, BACKEND_DIR)

os.environ["ENRICHMENT_LIVE_NET"] = "1"
os.environ["ENRICHMENT_TIMEOUT_S"] = "2.5"

import enrichment  # noqa: E402
from feature_extractor import FEATURE_COLUMNS, extract_features  # noqa: E402

OUT_DIR = os.path.dirname(os.path.abspath(__file__))
REALISTIC_60K = os.path.join(ROOT_DIR, "phishguard_v3", "REALISTIC_60K.csv")
OUT_CSV = os.path.join(OUT_DIR, "LIVE_M3_M4_PROBED.csv")

MODERN_LEGIT_URLS = [
    "https://www.google.com/",
    "https://www.google.com/search?q=machine+learning+phishing+detection&oq=machine+learning",
    "https://docs.google.com/document/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms/edit",
    "https://accounts.google.com/ServiceLogin?continue=https://mail.google.com/mail/",
    "https://chromewebstore.google.com/detail/ublock-origin/cjpalhdlnbpafiamejdnhcphjbkeiagm",
    "https://github.com/",
    "https://github.com/PoornachandranNC/phishguard/blob/main/backend/app.py",
    "https://github.com/scikit-learn/scikit-learn/releases",
    "https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster-than-processing-an-unsorted-array",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://en.wikipedia.org/wiki/Transport_Layer_Security",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://pypi.org/project/scikit-learn/",
    "https://www.npmjs.com/package/next",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy",
    "https://portal.azure.com/",
    "https://learn.microsoft.com/en-us/azure/security/fundamentals/phishing",
    "https://www.amazon.com/dp/B08N5WRWNW?ref=ppx_yo2ov_dt_b_fed_asin_title",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://chatgpt.com/",
    "https://chatgpt.com/c/6745a1b2-1234-5678-9abc-def012345678",
    "https://claude.ai/",
    "https://vercel.com/docs/deployments/overview",
    "https://render.com/docs/web-services",
    "https://phishguard-phi-green.vercel.app/",
    "https://phishguard-phi-green.vercel.app/privacy",
    "https://huggingface.co/spaces",
    "https://arxiv.org/abs/2301.00001",
    "https://www.mit.edu/",
    "https://www.stanford.edu/",
    "https://www.usa.gov/",
    "https://www.nist.gov/cyberframework",
    "https://www.cloudflare.com/learning/security/threats/phishing-attack/",
    "https://stripe.com/docs/api/payment_intents",
    "https://www.paypal.com/us/home",
    "https://www.linkedin.com/feed/",
    "https://www.reddit.com/r/MachineLearning/",
    "https://medium.com/tag/cybersecurity",
    "https://www.netflix.com/browse",
    "https://open.spotify.com/",
    "https://www.bbc.com/news/technology",
    "https://www.nytimes.com/section/technology",
    "https://www.hdfcbank.com/",
    "https://www.onlinesbi.sbi/",
    "https://www.irctc.co.in/",
]


def _reg_domain(url: str) -> str:
    norm = url if "://" in url else f"https://{url}"
    ext = tldextract.extract(norm)
    return (ext.top_domain_under_public_suffix or urlparse(norm).hostname or "").lower()


def _fetch_iana_rdap_map() -> dict[str, str]:
    r = httpx.get("https://data.iana.org/rdap/dns.json", timeout=15.0)
    r.raise_for_status()
    services = r.json().get("services", [])
    tld_map = {}
    for tlds, urls in services:
        if urls:
            for t in tlds:
                tld_map[t.lower()] = urls[0].rstrip("/")
    return tld_map


def _gather_candidates(phish_target: int = 2000, legit_target: int = 2000, seed: int = 42):
    rng = random.Random(seed)

    # 1. Live Phishing URLs (OpenPhish + PhishTank)
    phish_raw: list[str] = []
    try:
        r_op = httpx.get("https://openphish.com/feed.txt", timeout=12.0, follow_redirects=True)
        if r_op.status_code == 200:
            phish_raw.extend([l.strip() for l in r_op.text.splitlines() if l.strip().startswith("http")])
    except Exception as exc:
        print(f"[warn] OpenPhish fetch failed: {exc}")

    try:
        r_pt = httpx.get("https://data.phishtank.com/data/online-valid.csv.bz2", timeout=25.0, follow_redirects=True)
        if r_pt.status_code == 200:
            pt_csv = bz2.decompress(r_pt.content).decode("utf-8", errors="replace")
            for row in csv.DictReader(io.StringIO(pt_csv)):
                u = (row.get("url") or "").strip()
                if u.startswith("http"):
                    phish_raw.append(u)
    except Exception as exc:
        print(f"[warn] PhishTank fetch failed: {exc}")

    rng.shuffle(phish_raw)
    phish_by_dom = defaultdict(int)
    phish_candidates: list[str] = []
    seen_p = set()
    for u in phish_raw:
        if u in seen_p:
            continue
        dom = _reg_domain(u)
        if not dom or phish_by_dom[dom] >= 2:
            continue
        seen_p.add(u)
        phish_by_dom[dom] += 1
        phish_candidates.append(u)
        if len(phish_candidates) >= phish_target:
            break

    # 2. Live Legitimate URLs (Modern + REALISTIC_60K Label=0)
    df = pd.read_csv(REALISTIC_60K)
    legit_raw = [str(u).strip() for u in df[df["Label"] == 0]["URL"].tolist()]
    rng.shuffle(legit_raw)

    legit_by_dom = defaultdict(int)
    legit_candidates: list[str] = []
    seen_l = set()

    for u in MODERN_LEGIT_URLS:
        dom = _reg_domain(u)
        seen_l.add(u)
        legit_by_dom[dom] += 1
        legit_candidates.append(u)

    for u in legit_raw:
        full_u = u if u.startswith(("http://", "https://")) else f"https://{u}"
        if full_u in seen_l:
            continue
        dom = _reg_domain(full_u)
        if not dom or legit_by_dom[dom] >= 2:
            continue
        seen_l.add(full_u)
        legit_by_dom[dom] += 1
        legit_candidates.append(full_u)
        if len(legit_candidates) >= legit_target:
            break

    print(f"Candidates -> Phishing: {len(phish_candidates)} ({len(phish_by_dom)} domains), Legit: {len(legit_candidates)} ({len(legit_by_dom)} domains)")
    return [(u, 1) for u in phish_candidates] + [(u, 0) for u in legit_candidates]


async def _probe_all(items: list[tuple[str, int]], rdap_map: dict[str, str], concurrency: int = 10):
    rng = random.Random(42)
    shuffled = list(items)
    rng.shuffle(shuffled)

    sem = asyncio.Semaphore(concurrency)
    limits = httpx.Limits(max_connections=30, max_keepalive_connections=15)
    results = []
    done_cnt = 0
    t0 = time.perf_counter()

    async with httpx.AsyncClient(limits=limits) as client:
        async def _worker(url: str, label: int):
            nonlocal done_cnt
            async with sem:
                try:
                    probe = await enrichment.probe_m3_m4_async(url, client, rdap_tld_map=rdap_map)
                    m34 = probe["m3_m4_features"]
                    # Anti-leakage: retain only domains that actually resolve live today
                    if m34["DNS_IP_Count"] > 0:
                        row_df = extract_features(url, network_features=m34)
                        rec = row_df.iloc[0].to_dict()
                        rec["URL"] = url
                        rec["Label"] = label
                        rec["RegDomain"] = _reg_domain(url)
                        results.append(rec)
                except Exception:
                    pass
                finally:
                    done_cnt += 1
                    if done_cnt % 150 == 0:
                        elapsed = time.perf_counter() - t0
                        print(f"  Probed {done_cnt}/{len(shuffled)} ({elapsed:.1f}s), live_resolved={len(results)}", flush=True)

        await asyncio.gather(*[_worker(u, y) for u, y in shuffled])

    return results


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    print("1. Fetching IANA RDAP bootstrap map...", flush=True)
    rdap_map = _fetch_iana_rdap_map()
    print(f"   Mapped {len(rdap_map)} TLDs.", flush=True)

    print("2. Gathering balanced live candidates...", flush=True)
    candidates = _gather_candidates(phish_target=900, legit_target=900, seed=42)

    print("3. Probing M3 (RDAP/WHOIS + DoH DNS) & M4 (TLS Certificate)...", flush=True)
    rows = asyncio.run(_probe_all(candidates, rdap_map, concurrency=10))

    df_live = pd.DataFrame(rows)
    df_p = df_live[df_live["Label"] == 1]
    df_l = df_live[df_live["Label"] == 0]
    n_bal = min(len(df_p), len(df_l))
    print(f"Live resolved -> Phishing: {len(df_p)}, Legitimate: {len(df_l)} -> balancing to {n_bal} each")

    df_bal = pd.concat([
        df_p.sample(n=n_bal, random_state=42),
        df_l.sample(n=n_bal, random_state=42),
    ], ignore_index=True).sample(frac=1.0, random_state=42).reset_index(drop=True)

    cols = ["URL", "Label", "RegDomain"] + FEATURE_COLUMNS
    df_bal = df_bal[cols]
    df_bal.to_csv(OUT_CSV, index=False)
    print(f"Saved balanced live M3+M4 dataset ({len(df_bal)} rows, {len(FEATURE_COLUMNS)} features) to {OUT_CSV}")

    # Quick signal summary
    for feat in ["Domain_Age_Days", "Domain_Expiry_Days", "DNS_TTL_Seconds", "MX_Record_Present", "TLS_Valid", "TLS_Cert_Age_Days", "TLS_Validity_Span_Days", "TLS_SAN_Count"]:
        sub_l = df_bal[(df_bal["Label"] == 0) & (df_bal[feat] >= 0)][feat]
        sub_p = df_bal[(df_bal["Label"] == 1) & (df_bal[feat] >= 0)][feat]
        print(
            f"  {feat:25s} | Legit(n={len(sub_l):4d}) med={sub_l.median() if len(sub_l) else -1:8.1f} | "
            f"Phish(n={len(sub_p):4d}) med={sub_p.median() if len(sub_p) else -1:8.1f}"
        )


if __name__ == "__main__":
    main()
