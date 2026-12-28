"""
build_v5_dataset.py
Collects a balanced, zero-leakage live dataset with all 56 PhishGuard V5 features:
  - 36 Lexical features
  - 12 M3+M4 WHOIS/RDAP, DoH DNS, and TLS Certificate features
  -  8 M2 DOM / HTML structural features

Anti-leakage rule: keeps ONLY URLs that both resolve live DNS (DNS_IP_Count > 0)
AND return valid HTML (DOM_Form_Count >= 0) across both classes, balanced 50/50.
"""

import asyncio
import os
import random
import sys
import time
from urllib.parse import urlparse

import httpx
import pandas as pd

V5_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(V5_DIR, ".."))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
V4_DIR = os.path.join(ROOT_DIR, "phishguard_v4")

for p in (BACKEND_DIR, V4_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

os.environ["ENRICHMENT_LIVE_NET"] = "1"
os.environ["ENRICHMENT_TIMEOUT_S"] = "2.5"
os.environ["DOM_FETCH_TIMEOUT_S"] = "2.8"

import enrichment  # noqa: E402
from feature_extractor import FEATURE_COLUMNS, extract_features  # noqa: E402
import build_v4_dataset  # noqa: E402

OUT_CSV = os.path.join(V5_DIR, "LIVE_M2_M3_M4_PROBED.csv")


async def _probe_all_v5(items: list[tuple[str, int]], rdap_map: dict[str, str], concurrency: int = 12):
    rng = random.Random(42)
    shuffled = list(items)
    rng.shuffle(shuffled)

    sem = asyncio.Semaphore(concurrency)
    limits = httpx.Limits(max_connections=35, max_keepalive_connections=15)
    results = []
    done_cnt = 0
    t0 = time.perf_counter()

    async with httpx.AsyncClient(limits=limits) as client:
        async def _worker(url: str, label: int):
            nonlocal done_cnt
            async with sem:
                try:
                    m34_res, dom_res = await asyncio.gather(
                        enrichment.probe_m3_m4_async(url, client, rdap_tld_map=rdap_map),
                        enrichment.fetch_dom_features_async(url, client),
                    )
                    m34 = m34_res["m3_m4_features"]
                    # Anti-leakage: retain only live URLs where BOTH DNS resolved AND HTML parsed
                    if m34["DNS_IP_Count"] > 0 and dom_res["DOM_Form_Count"] >= 0:
                        row_df = extract_features(url, network_features=m34, dom_features=dom_res)
                        rec = row_df.iloc[0].to_dict()
                        rec["URL"] = url
                        rec["Label"] = label
                        rec["RegDomain"] = build_v4_dataset._reg_domain(url)
                        results.append(rec)
                except Exception:
                    pass
                finally:
                    done_cnt += 1
                    if done_cnt % 150 == 0:
                        elapsed = time.perf_counter() - t0
                        print(f"  Probed {done_cnt}/{len(shuffled)} ({elapsed:.1f}s), live_html_ok={len(results)}", flush=True)

        await asyncio.gather(*[_worker(u, y) for u, y in shuffled])

    return results


def main():
    os.makedirs(V5_DIR, exist_ok=True)
    print("1. Fetching IANA RDAP bootstrap map...", flush=True)
    rdap_map = build_v4_dataset._fetch_iana_rdap_map()
    print(f"   Mapped {len(rdap_map)} TLDs.", flush=True)

    print("2. Gathering balanced live candidates...", flush=True)
    candidates = build_v4_dataset._gather_candidates(phish_target=1100, legit_target=1100, seed=42)

    print("3. Probing M2 (DOM/HTML) + M3 (RDAP/DNS) + M4 (TLS)...", flush=True)
    rows = asyncio.run(_probe_all_v5(candidates, rdap_map, concurrency=12))

    df_live = pd.DataFrame(rows)
    df_p = df_live[df_live["Label"] == 1]
    df_l = df_live[df_live["Label"] == 0]
    n_bal = min(len(df_p), len(df_l))
    print(f"Live HTML+DNS resolved -> Phishing: {len(df_p)}, Legitimate: {len(df_l)} -> balancing to {n_bal} each", flush=True)

    df_bal = pd.concat([
        df_p.sample(n=n_bal, random_state=42),
        df_l.sample(n=n_bal, random_state=42),
    ], ignore_index=True).sample(frac=1.0, random_state=42).reset_index(drop=True)

    cols = ["URL", "Label", "RegDomain"] + FEATURE_COLUMNS
    df_bal = df_bal[cols]
    df_bal.to_csv(OUT_CSV, index=False)
    print(f"Saved balanced 56-feature live dataset ({len(df_bal)} rows) to {OUT_CSV}", flush=True)

    for feat in [
        "DOM_Form_Count",
        "DOM_Password_Input_Count",
        "DOM_Hidden_Input_Count",
        "DOM_Iframe_Count",
        "DOM_External_Form_Action",
        "DOM_External_Resource_Ratio",
        "DOM_Favicon_Mismatch",
        "DOM_Title_Brand_Mismatch",
        "Domain_Age_Days",
        "MX_Record_Present",
        "TLS_Valid",
    ]:
        sub_l = df_bal[df_bal["Label"] == 0][feat]
        sub_p = df_bal[df_bal["Label"] == 1][feat]
        print(
            f"  {feat:28s} | Legit mean={sub_l.mean():7.2f} med={sub_l.median():7.2f} | "
            f"Phish mean={sub_p.mean():7.2f} med={sub_p.median():7.2f}",
            flush=True,
        )


if __name__ == "__main__":
    main()
