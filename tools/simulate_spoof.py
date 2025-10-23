
---

## `tools/simulate_spoof.py`
```python
#!/usr/bin/env python3
"""
Generate a PCAP file with:
 - one legitimate DNS response for example.com (answer 93.184.216.34)
 - one spoofed DNS response for example.com (answer 1.2.3.4) pretending to come from 198.51.100.5

This script DOES NOT send packets on the network. It writes sample_spoof.pcap to the cwd.
"""

from scapy.all import IP, UDP, DNS, DNSQR, DNSRR, Ether, wrpcap, DNSRROPT
import time

PCAP_FILE = "sample_spoof.pcap"

def make_dns_response(txid, qname, answer_ip, src_ip, dst_ip="192.0.2.100", src_port=53, dst_port=53000):
    """
    Build a DNS response packet (Ether/IP/UDP/DNS) suitable for writing to pcap.
    dst_ip and dst_port are the "client" that asked the query.
    """
    ip = IP(src=src_ip, dst=dst_ip)
    udp = UDP(sport=src_port, dport=dst_port)
    dns = DNS(
        id=txid,
        qr=1,  # response
        aa=1,
        rd=1,
        qdcount=1,
        ancount=1,
        qd=DNSQR(qname=qname, qtype="A"),
        an=DNSRR(rrname=qname + ("" if qname.endswith(".") else "."), type="A", rdata=answer_ip, ttl=300),
    )
    pkt = ip/udp/dns
    return pkt

def main():
    now = int(time.time())
    packets = []

    # Legitimate response: authoritative server 198.51.100.10 -> client 192.0.2.100
    legit = make_dns_response(
        txid=0x1a2b,
        qname="example.com",
        answer_ip="93.184.216.34",
        src_ip="198.51.100.10",
        dst_ip="192.0.2.100",
        dst_port=53000
    )
    packets.append(legit)

    # Spoofed response: attacker IP pretending to be resolver -> client
    spoof = make_dns_response(
        txid=0x1a2b,  # same txid to mimic forged response race
        qname="example.com",
        answer_ip="1.2.3.4",
        src_ip="198.51.100.5",
        dst_ip="192.0.2.100",
        dst_port=53000
    )
    # mark spoof as slightly later in time
    packets.append(spoof)

    # Another legitimate response for iana.org
    iana_legit = make_dns_response(
        txid=0x2b3c,
        qname="iana.org",
        answer_ip="199.43.135.53",
        src_ip="203.0.113.8",
        dst_ip="192.0.2.100",
        dst_port=53001
    )
    packets.append(iana_legit)

    # Write to PCAP
    wrpcap(PCAP_FILE, packets)
    print(f"Wrote {len(packets)} packets to {PCAP_FILE}")

if __name__ == "__main__":
    main()
