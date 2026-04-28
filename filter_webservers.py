"""
Step 1: Load domains from the Tranco CSV and filter down to only
        the ones that respond like a web server on port 80 or 443.
        Also records whether port 80 redirects to HTTPS.

Outputs:
  webservers.txt   one domain per line (input to downstream scans)
  redirects.csv    domain,redirects_to_https for every responsive host
"""

import asyncio
import csv
from pathlib import Path
from config import INPUT_FILE, TOP_N, HTTP_TIMEOUT, CONCURRENCY, OUTPUT_WEBSERVERS

OUTPUT_REDIRECTS = "redirects.csv"


def load_domains(file):
    """Read the top TOP_N domain names from a CSV file."""
    domains = []
    with open(file) as f:
        for i, row in enumerate(csv.reader(f)):
            if i >= TOP_N:
                break
            domains.append(row[1].strip())
    return domains


def is_https_redirect(response_bytes):
    """Return True if the response is a 3xx redirect pointing to an https:// URL."""
    try:
        text = response_bytes.decode(errors="ignore")
        lines = text.splitlines()
        status_code = int(lines[0].split()[1])  # e.g. "HTTP/1.1 301 ..." -> 301
        if 300 <= status_code < 400:
            for line in lines[1:]:
                if line.lower().startswith("location:"):
                    location = line.split(":", 1)[1].strip()
                    return location.startswith("https://")
    except Exception:
        pass
    return False


async def check_webserver(domain, sem):
    """Try port 80 then 443. Return a dict with the domain and redirect info, or None."""
    async with sem:  # sem limits how many domains run at once
        redirects_to_https = None  # None means port 80 never responded

        for port in (80, 443):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(domain, port), timeout=HTTP_TIMEOUT
                )
                writer.write(f"HEAD / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n".encode())
                await writer.drain()

                data = await asyncio.wait_for(reader.read(1024), timeout=HTTP_TIMEOUT)
                writer.close()
                await writer.wait_closed()

                if b"HTTP/" in data:
                    if port == 80:
                        redirects_to_https = is_https_redirect(data)
                    else:
                        return {"domain": domain, "redirects_to_https": redirects_to_https}
            except Exception as e:
                print(f"{domain}:{port} -> {type(e).__name__}: {e}")
                continue

        if redirects_to_https is not None:
            return {"domain": domain, "redirects_to_https": redirects_to_https}
    return None


async def filter_webservers(domains):
    """Check all domains in parallel, return only the ones that responded."""
    sem = asyncio.Semaphore(CONCURRENCY)
    results = await asyncio.gather(*[check_webserver(d, sem) for d in domains])
    return [r for r in results if r]


async def run():
    domains = load_domains(INPUT_FILE)
    print(f"Loaded {len(domains)} domains")

    webservers = await filter_webservers(domains)
    print(f"Web servers found: {len(webservers)}")

    redirecting = [w for w in webservers if w["redirects_to_https"] is True]
    print(f"Redirect HTTP->HTTPS: {len(redirecting)} / {len(webservers)} ({100*len(redirecting)//len(webservers)}%)")

    domain_names = [w["domain"] for w in webservers]
    Path(OUTPUT_WEBSERVERS).write_text("\n".join(domain_names))
    print(f"Saved to {OUTPUT_WEBSERVERS}")

    with open(OUTPUT_REDIRECTS, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["domain", "redirects_to_https"])
        for w in webservers:
            writer.writerow([w["domain"], w["redirects_to_https"]])
    print(f"Saved redirect data to {OUTPUT_REDIRECTS}")

    return domain_names


if __name__ == "__main__":
    asyncio.run(run())
