"""
Full data collection pipeline. Runs all three stages in order.

  filter_webservers.py  — find which domains are web servers
  scan_tls.py           — run zgrab2 TLS scan on those domains
  parse_tls.py          — extract cipher suites from the scan output

You can also run each stage individually if you only need to redo part of the pipeline.
"""

import asyncio
from filter_webservers import run as filter_webservers
from scan_tls import run_tls_scan as scan_tls
from parse_tls import run as parse_tls


async def main():
    print("=== Filter web servers ===")
    await filter_webservers()

    print("\n=== TLS scan ===")
    scan_tls()

    print("\n=== Parse TLS results ===")
    parse_tls()

    print("\nDone.")


if __name__ == "__main__":
    asyncio.run(main())
