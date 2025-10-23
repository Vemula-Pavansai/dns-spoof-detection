# DNS Spoof Detector (Compressed PoC)

Small, practical PoC to detect DNS spoofed responses by:
- parsing DNS responses (from PCAP or live sniffing),
- cross-checking answers with authoritative nameservers,
- applying simple heuristics (TTL anomalies, authoritative mismatch),
- storing events + evidence in a small SQLite DB,
- enabling safe testing via generated `sample_spoof.pcap`.

## Quickstart (local, safe)

1. Create virtualenv and install:
   ```bash
   python -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt

python tools/simulate_spoof.py
# output: sample_spoof.pcap

python src/main.py pcap sample_spoof.pcap --export results.csv

python src/main.py check-file tools/sample_hosts.txt --output results.csv

sudo python src/main.py sniff --interface eth0 --duration 30
