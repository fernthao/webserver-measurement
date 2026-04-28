"""
Step 4: Classify each web server's hosting provider.

Two passes:
  1. Reverse-DNS on the resolved IP (cheap; covers most CDNs/clouds).
  2. HTTPS HEAD request to scrape provider-revealing headers (slower,
     run on a sample to confirm and fill in 'unknown' from pass 1).

Input:  domain_ip.tsv   (written by resolve_ips.py: 'domain<TAB>ip')
Output: provider_map.json
"""

import asyncio
import json
import socket
import random
from pathlib import Path

import aiohttp

from config import CONCURRENCY

INPUT = "domain_ip.tsv"
OUTPUT = "provider_map.json"
HEADER_SAMPLE_SIZE = 50_000      # cap header pass at this many domains
HEADER_TIMEOUT = 5

# (substring, provider) — checked in order against PTR (lower-cased)
PTR_RULES = [
    ("amazonaws.com", "AWS"),
    ("cloudfront.net", "AWS"),
    ("cloudflare.com", "Cloudflare"),
    ("cloudflare.net", "Cloudflare"),
    ("googleusercontent.com", "Google"),
    ("1e100.net", "Google"),
    ("googlehosted.com", "Google"),
    ("azure.com", "Azure"),
    ("azureedge.net", "Azure"),
    ("azurewebsites.net", "Azure"),
    ("fastly.net", "Fastly"),
    ("akamai", "Akamai"),
    ("akamaitechnologies.com", "Akamai"),
    ("akamaiedge.net", "Akamai"),
    ("github.io", "GitHub"),
    ("githubusercontent.com", "GitHub"),
    ("vercel.app", "Vercel"),
    ("netlify.com", "Netlify"),
    ("digitalocean.com", "DigitalOcean"),
    ("linode.com", "Linode"),
    ("oraclecloud.com", "Oracle"),
    ("ovh.net", "OVH"),
    ("hetzner.de", "Hetzner"),
]

# Header signatures: header name (lower) -> substring -> provider
# Pure presence of these headers also signals the provider.
HEADER_PRESENCE = {
    "x-amz-rid": "AWS",
    "x-amz-cf-pop": "AWS",
    "x-amz-cf-id": "AWS",
    "x-amz-request-id": "AWS",
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "x-azure-ref": "Azure",
    "x-msedge-ref": "Azure",
    "x-fastly-request-id": "Fastly",
    "x-served-by": "Fastly",
    "x-vercel-id": "Vercel",
    "x-vercel-cache": "Vercel",
    "x-github-request-id": "GitHub",
    "x-goog-generation": "Google",
}

# Substring matches in `server` and `via` headers
SERVER_RULES = [
    ("cloudflare", "Cloudflare"),
    ("cloudfront", "AWS"),
    ("amazons3", "AWS"),
    ("awselb", "AWS"),
    ("akamaighost", "Akamai"),
    ("akamai", "Akamai"),
    ("microsoft-iis", "Microsoft-IIS"),
    ("gws", "Google"),
    ("gse", "Google"),
    ("varnish", "Fastly"),
    ("vercel", "Vercel"),
    ("netlify", "Netlify"),
]


def classify_ptr(ptr):
    if not ptr:
        return None
    p = ptr.lower()
    for needle, prov in PTR_RULES:
        if needle in p:
            return prov
    return None


def classify_headers(headers):
    h = {k.lower(): v for k, v in headers.items()}
    for name, prov in HEADER_PRESENCE.items():
        if name in h:
            return prov
    for field in ("server", "via", "x-powered-by"):
        if field in h:
            v = h[field].lower()
            for needle, prov in SERVER_RULES:
                if needle in v:
                    return prov
    return None


async def reverse_dns(ip, sem, loop):
    async with sem:
        try:
            host, _, _ = await loop.run_in_executor(None, socket.gethostbyaddr, ip)
            return ip, host
        except Exception:
            return ip, None


async def fetch_headers(session, domain, sem):
    async with sem:
        url = f"https://{domain}/"
        try:
            async with session.head(url, allow_redirects=True,
                                    timeout=aiohttp.ClientTimeout(total=HEADER_TIMEOUT)) as r:
                return domain, dict(r.headers)
        except Exception:
            try:
                async with session.get(url, allow_redirects=True,
                                       timeout=aiohttp.ClientTimeout(total=HEADER_TIMEOUT)) as r:
                    return domain, dict(r.headers)
            except Exception:
                return domain, None


async def run():
    pairs = []
    for line in Path(INPUT).read_text().splitlines():
        if "\t" in line:
            d, ip = line.split("\t", 1)
            pairs.append((d.strip(), ip.strip()))
    print(f"Loaded {len(pairs)} domain->ip pairs")

    unique_ips = sorted({ip for _, ip in pairs})
    print(f"Unique IPs to reverse-resolve: {len(unique_ips)}")

    sem = asyncio.Semaphore(CONCURRENCY)
    loop = asyncio.get_running_loop()
    rdns_results = await asyncio.gather(*[reverse_dns(ip, sem, loop) for ip in unique_ips])
    ptr_map = dict(rdns_results)
    print(f"Reverse DNS done; {sum(1 for v in ptr_map.values() if v)} resolved")

    classified = {}
    for d, ip in pairs:
        ptr = ptr_map.get(ip)
        classified[d] = {
            "ip": ip,
            "ptr": ptr,
            "provider_ptr": classify_ptr(ptr),
            "provider_header": None,
            "headers": None,
        }

    unknown_domains = [d for d, info in classified.items() if not info["provider_ptr"]]
    sample_pool = unknown_domains if len(unknown_domains) <= HEADER_SAMPLE_SIZE \
        else random.sample(unknown_domains, HEADER_SAMPLE_SIZE)
    print(f"Header pass on {len(sample_pool)} domains (unknown after rDNS)")

    header_sem = asyncio.Semaphore(min(CONCURRENCY, 200))
    connector = aiohttp.TCPConnector(limit=200, ssl=False)
    async with aiohttp.ClientSession(connector=connector,
                                     headers={"User-Agent": "csds426-research/1.0"}) as session:
        tasks = [fetch_headers(session, d, header_sem) for d in sample_pool]
        for coro in asyncio.as_completed(tasks):
            d, headers = await coro
            if headers:
                interesting = {k: v for k, v in headers.items()
                               if k.lower() in HEADER_PRESENCE
                               or k.lower() in ("server", "via", "x-powered-by")}
                classified[d]["headers"] = interesting
                classified[d]["provider_header"] = classify_headers(headers)

    for d, info in classified.items():
        info["provider"] = info["provider_header"] or info["provider_ptr"] or "Unknown"

    Path(OUTPUT).write_text(json.dumps(classified))
    from collections import Counter
    counts = Counter(info["provider"] for info in classified.values())
    print(f"\nProvider breakdown (top 15):")
    for prov, n in counts.most_common(15):
        print(f"  {prov:25s} {n:7d}  {100*n/len(classified):5.1f}%")
    print(f"\nWrote {OUTPUT}")


if __name__ == "__main__":
    asyncio.run(run())
