import json
from collections import Counter
from datetime import datetime
import matplotlib.pyplot as plt

INPUT_FILE = "tls_results.json"

# Read the combined JSON Lines file produced by step 2.
# Each line is one zgrab2 result tagged with the TLS version that was forced.
records = []
with open(INPUT_FILE) as f:
    for line in f:
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except Exception as e:
                print(f"Skipping malformed line: {e}")

# Only keep records where the TLS handshake actually succeeded
successful = [r for r in records if r.get("data", {}).get("tls", {}).get("status") == "success"]

log_file = open("skipped_records.log", "w")

tls_versions = []
key_lengths_ecdsa = []
key_lengths_rsa = []
valid_days_list = []
ca_issuers = []

for data in successful:
    try:
        result = data["data"]["tls"]["result"]
        server_hello = result["handshake_log"]["server_hello"]
        cert = result["handshake_log"]["server_certificates"]["certificate"]["parsed"]

        # Use the version tag we added in step 2 (e.g. "tls1.2").
        # This reflects which version the server *accepted*, not what zgrab2 negotiated.
        tls_versions.append(data.get("tls_version", "unknown"))

        # Key algorithm and length
        key_algo = cert["subject_key_info"]["key_algorithm"]["name"]
        if key_algo == "ECDSA":
            key_lengths_ecdsa.append(cert["subject_key_info"]["ecdsa_public_key"]["length"])
        elif key_algo == "RSA":
            key_lengths_rsa.append(cert["subject_key_info"]["rsa_public_key"]["length"])

        # Certificate validity duration in days
        valid_from_dt = datetime.fromisoformat(cert["validity"]["start"].replace("Z", "+00:00"))
        valid_to_dt = datetime.fromisoformat(cert["validity"]["end"].replace("Z", "+00:00"))
        valid_days_list.append((valid_to_dt - valid_from_dt).days)

        # CA issuer
        issuer = cert.get("issuer", {})
        organization = None
        if isinstance(issuer, dict) and issuer.get("organization"):
            org = issuer["organization"]
            organization = org[0] if isinstance(org, list) else org
        ca_issuers.append(organization or cert.get("issuer_dn", "Unknown"))

    except Exception as e:
        print(f"Skipping record due to error: {e}")
        log_file.write(f"{e}\n{json.dumps(data)}\n\n")

log_file.close()


# --- Plot 1: TLS Version Distribution ---
# Maps our step-2 tags to readable labels
VERSION_LABELS = {"tls1.0": "TLS 1.0", "tls1.1": "TLS 1.1", "tls1.2": "TLS 1.2", "tls1.3": "TLS 1.3"}
order = ["TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "Unknown"]
version_counts = Counter(VERSION_LABELS.get(v, "Unknown") for v in tls_versions)
counts_ordered = [version_counts.get(v, 0) for v in order]

plt.figure(figsize=(6, 4))
plt.bar(order, counts_ordered, color="skyblue")
plt.title("TLS Version Support Distribution")
plt.xlabel("TLS Version")
plt.ylabel("Number of Web Servers")
plt.xticks(rotation=45)
plt.tight_layout()
plt.savefig("tls_version_distribution.png", dpi=300)
plt.show()


# --- Plot 2: CA Market Share ---
if ca_issuers:
    ca_counts = Counter(ca_issuers)
    top_n = 10
    ca_labels, ca_values = zip(*ca_counts.most_common(top_n))
    if len(ca_counts) > top_n:
        other_count = sum(v for k, v in ca_counts.items() if k not in ca_labels)
        ca_labels = list(ca_labels) + ["Other"]
        ca_values = list(ca_values) + [other_count]
    plt.figure(figsize=(10, 5))
    plt.bar(ca_labels, ca_values, color="purple")
    plt.title("CA Market Share (Top 10)")
    plt.xlabel("Certificate Authority")
    plt.ylabel("Number of Web Servers")
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    plt.show()


# --- Plot 3: Certificate Expiration Histogram ---
now = datetime.now().astimezone()
days_until_expiry = []
for data in successful:
    try:
        cert = data["data"]["tls"]["result"]["handshake_log"]["server_certificates"]["certificate"]["parsed"]
        valid_to_dt = datetime.fromisoformat(cert["validity"]["end"].replace("Z", "+00:00"))
        days_until_expiry.append((valid_to_dt - now).days)
    except Exception:
        continue

if days_until_expiry:
    plt.figure(figsize=(8, 5))
    plt.hist(days_until_expiry, bins=20, color="orange", edgecolor="black")
    plt.title("Certificate Expiration Histogram")
    plt.xlabel("Days Until Certificate Expiration")
    plt.ylabel("Number of Web Servers")
    plt.tight_layout()
    plt.show()


# --- Plot 4: Certificate Key Length Distribution ---
if key_lengths_ecdsa:
    plt.figure(figsize=(8, 5))
    plt.hist(key_lengths_ecdsa, bins=range(min(key_lengths_ecdsa), max(key_lengths_ecdsa) + 2, 32),
             color="green", edgecolor="black", align="left")
    plt.title("Certificate Key Length Distribution - ECDSA")
    plt.xlabel("Public Key Length (bits)")
    plt.ylabel("Number of Web Servers")
    plt.tight_layout()
    plt.show()

if key_lengths_rsa:
    plt.figure(figsize=(8, 5))
    plt.hist(key_lengths_rsa, bins=range(min(key_lengths_rsa), max(key_lengths_rsa) + 2, 32),
             color="green", edgecolor="black", align="left")
    plt.title("Certificate Key Length Distribution - RSA")
    plt.xlabel("Public Key Length (bits)")
    plt.ylabel("Number of Web Servers")
    plt.tight_layout()
    plt.show()
