"""
Analyze the measurement results.

Input data:
  tls_results.json   (zgrab2 lines tagged with tls_version)
  provider_map.json  (from classify_provider.py)
  domain_ip.tsv      (from resolve_ips.py)
  ports/open_*.txt   (from scan_ports.sh)

Output: plots and summary.json.
"""

import json
import os
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib.pyplot as plt

TLS_FILE = "tls_results.json"
PROVIDER_FILE = "provider_map.json"
DOMAIN_IP_FILE = "domain_ip.tsv"
PORTS_DIR = "ports"

OUT_PROVIDER_BAR = "fig_provider_share.png"
OUT_TLS_BY_PROVIDER = "fig_tls_version_by_provider.png"
OUT_CA_BY_PROVIDER = "fig_ca_by_provider.png"
OUT_PORT_FREQ = "fig_port_frequency.png"
OUT_INSECURE_TLS = "fig_insecure_ports_vs_tls.png"
OUT_SUMMARY = "summary.json"

TOP_PROVIDERS = 8
TOP_CAS = 8
INSECURE_PORTS = {21, 23, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}
PORT_NAMES = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 53: "DNS",
    110: "POP3", 143: "IMAP", 465: "SMTPS", 587: "Submission",
    993: "IMAPS", 995: "POP3S", 1433: "MS-SQL", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 9200: "Elastic",
    11211: "Memcached", 27017: "MongoDB",
}


def load_provider_map():
    return json.loads(Path(PROVIDER_FILE).read_text())


def load_ip_to_domains():
    """ip -> [domains]"""
    m = defaultdict(list)
    for line in Path(DOMAIN_IP_FILE).read_text().splitlines():
        if "\t" in line:
            d, ip = line.split("\t", 1)
            m[ip.strip()].append(d.strip())
    return m


def stream_tls(path):
    """Yield (domain, tls_version, success_bool, parsed_record_or_None)."""
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            domain = rec.get("domain") or rec.get("ip")
            version = rec.get("tls_version", "unknown")
            tls = rec.get("data", {}).get("tls", {})
            ok = tls.get("status") == "success"
            yield domain, version, ok, rec if ok else None


def extract_cert_fields(rec):
    """Return (ca, key_algo, key_len, valid_days) or (None, ...)."""
    try:
        cert = rec["data"]["tls"]["result"]["handshake_log"]["server_certificates"]["certificate"]["parsed"]
    except Exception:
        return None, None, None, None
    issuer = cert.get("issuer", {})
    ca = None
    if isinstance(issuer, dict):
        for field in ("organization", "common_name"):
            v = issuer.get(field)
            if v:
                ca = v[0] if isinstance(v, list) else v
                break
    if not ca:
        ca = cert.get("issuer_dn", "Unknown")
    ski = cert.get("subject_key_info", {})
    key_algo = (ski.get("key_algorithm") or {}).get("name")
    key_len = None
    if key_algo == "RSA":
        key_len = ski.get("rsa_public_key", {}).get("length")
    elif key_algo == "ECDSA":
        key_len = ski.get("ecdsa_public_key", {}).get("length")
    return ca, key_algo, key_len, None


def main():
    print("Loading provider map...")
    prov_map = load_provider_map()
    print(f"  {len(prov_map)} domains classified")

    print("Streaming TLS results...")
    # domain -> set of versions where handshake succeeded
    versions_ok = defaultdict(set)
    # domain -> CA / key_algo from any successful handshake (prefer 1.3 then 1.2)
    domain_cert = {}
    # tally everything
    total_records = 0
    total_success = 0
    for domain, version, ok, rec in stream_tls(TLS_FILE):
        total_records += 1
        if not ok:
            continue
        total_success += 1
        versions_ok[domain].add(version)
        if domain not in domain_cert or version in ("tls1.3", "tls1.2"):
            ca, key_algo, key_len, _ = extract_cert_fields(rec)
            if ca:
                domain_cert[domain] = {"ca": ca, "key_algo": key_algo, "key_len": key_len, "from_version": version}
    print(f"  records={total_records} successful={total_success} unique_domains={len(versions_ok)}")

    # ---- Plot 1: provider market share ----
    prov_counts = Counter(info["provider"] for info in prov_map.values())
    top = prov_counts.most_common(TOP_PROVIDERS)
    other = sum(n for p, n in prov_counts.items() if p not in {x for x, _ in top})
    labels = [p for p, _ in top] + ["Other"]
    values = [n for _, n in top] + [other]
    plt.figure(figsize=(7, 4))
    plt.bar(labels, values, color="steelblue")
    plt.title("Hosting provider market share (Tranco top 1M web servers)")
    plt.ylabel("Number of web servers")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig(OUT_PROVIDER_BAR, dpi=200)
    plt.close()
    print(f"Wrote {OUT_PROVIDER_BAR}")

    # ---- Plot 2: TLS version success rate per provider ----
    top_provs = [p for p, _ in top]
    versions = ["tls1.0", "tls1.1", "tls1.2", "tls1.3"]
    # provider -> version -> count of domains that succeeded
    pv = {p: Counter() for p in top_provs}
    pv_total = Counter()
    for domain, info in prov_map.items():
        prov = info["provider"]
        if prov not in pv:
            continue
        pv_total[prov] += 1
        for v in versions_ok.get(domain, ()):
            pv[prov][v] += 1
    fig, ax = plt.subplots(figsize=(8, 4.5))
    width = 0.2
    x = list(range(len(top_provs)))
    for i, v in enumerate(versions):
        heights = [100 * pv[p][v] / max(pv_total[p], 1) for p in top_provs]
        ax.bar([xi + (i - 1.5) * width for xi in x], heights, width, label=v.upper())
    ax.set_xticks(x)
    ax.set_xticklabels(top_provs, rotation=30, ha="right")
    ax.set_ylabel("% of provider's hosts accepting handshake")
    ax.set_title("TLS version acceptance, per provider")
    ax.legend(loc="upper right", fontsize=8)
    plt.tight_layout()
    plt.savefig(OUT_TLS_BY_PROVIDER, dpi=200)
    plt.close()
    print(f"Wrote {OUT_TLS_BY_PROVIDER}")

    # ---- Plot 3: CA choice per provider ----
    # provider -> CA -> count
    prov_ca = defaultdict(Counter)
    for domain, cert in domain_cert.items():
        prov = prov_map.get(domain, {}).get("provider", "Unknown")
        if prov in top_provs:
            prov_ca[prov][cert["ca"]] += 1
    # find global top CAs
    global_ca = Counter()
    for c in prov_ca.values():
        global_ca.update(c)
    top_cas = [c for c, _ in global_ca.most_common(TOP_CAS)]
    fig, ax = plt.subplots(figsize=(9, 5))
    width = 0.8 / max(len(top_provs), 1)
    x = list(range(len(top_cas)))
    for i, prov in enumerate(top_provs):
        total = sum(prov_ca[prov].values()) or 1
        heights = [100 * prov_ca[prov].get(ca, 0) / total for ca in top_cas]
        ax.bar([xi + (i - len(top_provs)/2) * width for xi in x], heights, width, label=prov)
    ax.set_xticks(x)
    ax.set_xticklabels([ca[:30] for ca in top_cas], rotation=30, ha="right")
    ax.set_ylabel("% of provider's certificates")
    ax.set_title("Certificate Authority choice, per provider")
    ax.legend(loc="upper right", fontsize=7, ncol=2)
    plt.tight_layout()
    plt.savefig(OUT_CA_BY_PROVIDER, dpi=200)
    plt.close()
    print(f"Wrote {OUT_CA_BY_PROVIDER}")

    # ---- Plot 4: open-port frequencies ----
    port_open = {}  # port -> set of IPs
    for fname in sorted(os.listdir(PORTS_DIR)) if os.path.isdir(PORTS_DIR) else []:
        if not fname.startswith("open_") or not fname.endswith(".txt"):
            continue
        try:
            port = int(fname[len("open_"):-len(".txt")])
        except ValueError:
            continue
        ips = {ln.strip() for ln in Path(PORTS_DIR, fname).read_text().splitlines() if ln.strip()}
        port_open[port] = ips
    if port_open:
        sorted_ports = sorted(port_open)
        labels = [f"{p}\n{PORT_NAMES.get(p, '')}" for p in sorted_ports]
        values = [len(port_open[p]) for p in sorted_ports]
        colors = ["crimson" if p in INSECURE_PORTS else "steelblue" for p in sorted_ports]
        plt.figure(figsize=(11, 4.5))
        plt.bar(labels, values, color=colors)
        plt.title("Responsive IPs per port (red = insecure / shouldn't be public)")
        plt.ylabel("Number of IPs")
        plt.xticks(rotation=0, fontsize=8)
        plt.tight_layout()
        plt.savefig(OUT_PORT_FREQ, dpi=200)
        plt.close()
        print(f"Wrote {OUT_PORT_FREQ}")

    # ---- Plot 5: insecure ports vs TLS strength ----
    # Hosts exposing any insecure port → TLS-1.3 support rate vs the rest.
    if port_open:
        ip_to_domains = load_ip_to_domains()
        insecure_ips = set().union(*(port_open[p] for p in INSECURE_PORTS if p in port_open))
        insecure_domains = set()
        for ip in insecure_ips:
            insecure_domains.update(ip_to_domains.get(ip, []))
        all_domains = set(prov_map.keys())
        clean_domains = all_domains - insecure_domains

        def tls_rates(domains):
            n = len(domains) or 1
            rates = {}
            for v in versions:
                rates[v] = 100 * sum(1 for d in domains if v in versions_ok.get(d, ())) / n
            return rates, n

        ins_rates, n_ins = tls_rates(insecure_domains)
        clean_rates, n_clean = tls_rates(clean_domains)

        fig, ax = plt.subplots(figsize=(7, 4))
        width = 0.35
        x = list(range(len(versions)))
        ax.bar([xi - width/2 for xi in x],
               [ins_rates[v] for v in versions], width,
               label=f"Has insecure port (n={n_ins})", color="crimson")
        ax.bar([xi + width/2 for xi in x],
               [clean_rates[v] for v in versions], width,
               label=f"No insecure port (n={n_clean})", color="steelblue")
        ax.set_xticks(x)
        ax.set_xticklabels([v.upper() for v in versions])
        ax.set_ylabel("% of hosts accepting handshake")
        ax.set_title("TLS version acceptance: hosts with vs without exposed insecure ports")
        ax.legend()
        plt.tight_layout()
        plt.savefig(OUT_INSECURE_TLS, dpi=200)
        plt.close()
        print(f"Wrote {OUT_INSECURE_TLS}")
    else:
        ins_rates = clean_rates = {}
        n_ins = n_clean = 0

    # ---- Summary JSON ----
    summary = {
        "total_tls_records": total_records,
        "successful_handshakes": total_success,
        "unique_domains_with_tls": len(versions_ok),
        "domains_classified": len(prov_map),
        "provider_top": dict(top),
        "tls_version_by_provider_pct": {
            p: {v: round(100 * pv[p][v] / max(pv_total[p], 1), 2) for v in versions}
            for p in top_provs
        },
        "ports_responsive": {p: len(ips) for p, ips in port_open.items()} if port_open else {},
        "insecure_port_domains": n_ins,
        "clean_domains": n_clean,
        "tls_rates_insecure": ins_rates,
        "tls_rates_clean": clean_rates,
    }
    Path(OUT_SUMMARY).write_text(json.dumps(summary, indent=2))
    print(f"\nWrote {OUT_SUMMARY}")
    print("\nKey numbers:")
    for k, v in summary.items():
        if not isinstance(v, dict):
            print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
