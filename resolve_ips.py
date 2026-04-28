"""
Resolve every domain in webservers.txt to a single IPv4 address.
Output: ips.txt (one IP per line, deduplicated, suitable for zmap -w).

Run after filter_webservers.
"""

import asyncio
import socket
from pathlib import Path
from config import OUTPUT_WEBSERVERS, OUTPUT_IPS, CONCURRENCY


async def resolve_one(domain, sem, loop):
    async with sem:
        try:
            info = await loop.getaddrinfo(domain, None, family=socket.AF_INET)
            return domain, info[0][4][0]
        except Exception:
            return domain, None


async def run():
    domains = Path(OUTPUT_WEBSERVERS).read_text().splitlines()
    print(f"Resolving {len(domains)} domains...")

    sem = asyncio.Semaphore(CONCURRENCY)
    loop = asyncio.get_running_loop()
    results = await asyncio.gather(*[resolve_one(d, sem, loop) for d in domains])

    pairs = [(d, ip) for d, ip in results if ip]
    ips = sorted({ip for _, ip in pairs})

    Path(OUTPUT_IPS).write_text("\n".join(ips) + "\n")
    Path("domain_ip.tsv").write_text("\n".join(f"{d}\t{ip}" for d, ip in pairs) + "\n")

    print(f"Resolved {len(pairs)} domains -> {len(ips)} unique IPs")
    print(f"Wrote {OUTPUT_IPS} and domain_ip.tsv")


if __name__ == "__main__":
    asyncio.run(run())
