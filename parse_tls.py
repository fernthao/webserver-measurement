"""
Step 3: Parse the raw zgrab2 output and extract the fields we care about.
        Each record includes the domain, which TLS version was tested,
        and the cipher suite negotiated (if the handshake succeeded).

Input:  tls_results.json   (written by step 2)
Output: cipher_results.json
"""

import json
from config import OUTPUT_TLS


def parse_tls_results(file):
    """Read zgrab2 output and extract domain, tls_version, and cipher suite."""
    parsed = []
    with open(file) as f:
        for line in f:
            try:
                data = json.loads(line)
                domain = data.get("domain", data.get("ip"))
                version = data.get("tls_version")  # tagged by step 2
                cipher = data["data"]["tls"]["result"]["handshake_log"]["server_hello"]["cipher_suite"]
                parsed.append({"domain": domain, "tls_version": version, "cipher": cipher})
            except Exception:
                continue  # skip lines where the handshake failed or data is missing
    return parsed


def run():
    results = parse_tls_results(OUTPUT_TLS)

    with open("cipher_results.json", "w") as f:
        json.dump(results, f, indent=2)

    # quick summary: how many servers responded to each TLS version
    from collections import Counter
    counts = Counter(r["tls_version"] for r in results)
    total = len(set(r["domain"] for r in results))  # unique domains
    print(f"Unique domains with any TLS response: {total}")
    for version, count in sorted(counts.items()):
        print(f"  {version}: {count} servers ({100*count//total}%)")

    print(f"\nFull results saved to cipher_results.json")
    return results


if __name__ == "__main__":
    run()
