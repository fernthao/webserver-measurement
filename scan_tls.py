"""
Step 2: Run zgrab2 against the confirmed web servers, once per TLS version.
        Results from all versions are combined into one output file.
        Each line records the version that was forced, so step 3 can group by it.

Input:  webservers.txt       (written by step 1)
Output: tls_results.json     (one JSON object per line, tagged with tls_version)
"""

import json
import subprocess
from pathlib import Path
from config import OUTPUT_WEBSERVERS, OUTPUT_TLS, TLS_VERSIONS, ZGRAB_SENDERS

TEMP_OUTPUT = "tls_scan_temp.json" # for each version, combined later


def run_tls_scan():
    domains = Path(OUTPUT_WEBSERVERS).read_text().splitlines()
    print(f"Scanning {len(domains)} domains across {len(TLS_VERSIONS)} TLS versions...")

    # Clear the combined output file before appending
    Path(OUTPUT_TLS).write_text("")

    for version in TLS_VERSIONS:
        print(f"  Scanning {version}...")
        version_code = {
                "tls1.0": "769",
                "tls1.1": "770",
                "tls1.2": "771",
                "tls1.3": "772",
        }[version]
        subprocess.run([
            "zgrab2",
            "--senders", str(ZGRAB_SENDERS),
            "--input-file", OUTPUT_WEBSERVERS,
            "--output-file", TEMP_OUTPUT,
            "tls",
            "--port", "443",
            "connect-timeout", "8s"
            "--min-version", version_code,
            "--max-version", version_code,
        ])

        # Tag each result line with the TLS version and append to the combined file
        with open(TEMP_OUTPUT) as src, open(OUTPUT_TLS, "a") as dst:
            for line in src:
                try:
                    record = json.loads(line)
                    record["tls_version"] = version  # add the version forced
                    dst.write(json.dumps(record) + "\n")
                except Exception:
                    continue  # skip malformed lines

    Path(TEMP_OUTPUT).unlink()  # clean up the temp file
    print(f"TLS scan complete. Results in {OUTPUT_TLS}")


if __name__ == "__main__":
    run_tls_scan()
