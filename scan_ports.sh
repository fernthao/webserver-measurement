#!/bin/bash
# Step 5: zmap port sweep across all IPs in ips.txt.

set -euo pipefail

IPS="${IPS:-ips.txt}"
OUT="${OUT:-ports}"
RATE="${RATE:-10M}"

# Ports of interest besides 22/80/443:
#   21   FTP                23   Telnet
#   25   SMTP               53   DNS (TCP)
#   110  POP3               143  IMAP
#   465  SMTPS              587  Submission
#   993  IMAPS              995  POP3S
#   1433 MS-SQL             3306 MySQL
#   3389 RDP                5432 PostgreSQL
#   5900 VNC                6379 Redis
#   8080 HTTP-alt           8443 HTTPS-alt
#   9200 Elasticsearch      11211 Memcached
#   27017 MongoDB
PORTS=(21 23 25 53 110 143 465 587 993 995 1433 3306 3389 5432 5900 6379 8080 8443 9200 11211 27017)

mkdir -p "$OUT"

if [[ ! -s "$IPS" ]]; then
    echo "Missing or empty $IPS — run resolve_ips.py first." >&2
    exit 1
fi

echo "Targets: $(wc -l < "$IPS") IPs"
echo "Ports:   ${PORTS[*]}"
echo "Rate:    $RATE"

for p in "${PORTS[@]}"; do
    out_file="$OUT/open_${p}.txt"
    log_file="$OUT/log_${p}.txt"
    echo "=== port $p ==="
    sudo zmap \
        -p "$p" \
        -B "$RATE" \
        -w "$IPS" \
        --output-fields=saddr \
        -o "$out_file" \
        2> >(tee "$log_file" >&2) || {
            echo "zmap failed on port $p (continuing)" >&2
        }
    echo "  -> $(wc -l < "$out_file" 2>/dev/null || echo 0) responsive"
done

echo "Done. Per-port results in $OUT/"
