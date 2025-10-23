"""
Parser: accepts Scapy packets (live sniff or rdpcap) and produces normalized events.

Normalized event format (dict):
{
  "timestamp": float,
  "qname": "example.com",
  "qtype": "A",
  "answers": [{"rdata":"1.2.3.4", "ttl":300, "type":"A"}, ...],
  "txid": 1234,
  "src_ip": "198.51.100.10",
  "src_port": 53,
  "raw": <scapy pkt repr or bytes>
}
"""

from scapy.all import DNS, IP, rdpcap, sniff
from datetime import datetime
from .utils import LOGGER

def normalize_dns_packet(pkt):
    if not pkt:
        return None
    if not pkt.haslayer(DNS):
        return None
    dns = pkt.getlayer(DNS)
    ip = pkt.getlayer(IP)
    if dns.qdcount < 1 and dns.qd is None:
        qname = None
    else:
        try:
            qname = dns.qd.qname.decode() if isinstance(dns.qd.qname, bytes) else str(dns.qd.qname)
        except Exception:
            qname = str(dns.qd.qname) if dns.qd and hasattr(dns.qd, 'qname') else None
    answers = []
    try:
        for i in range(dns.ancount):
            an = dns.an[i]
            rdata = None
            try:
                rdata = an.rdata.toText() if hasattr(an, 'rdata') else str(an.rdata)
            except Exception:
                rdata = str(getattr(an, 'rdata', ''))
            answers.append({
                "rrname": (an.rrname.decode() if isinstance(an.rrname, bytes) else str(an.rrname)) if hasattr(an, 'rrname') else None,
                "type": an.type if hasattr(an, 'type') else None,
                "rdata": rdata,
                "ttl": an.ttl if hasattr(an, 'ttl') else None
            })
    except Exception:
        # ancount may be 0 or indexing error
        answers = []
    event = {
        "timestamp": float(pkt.time) if hasattr(pkt, 'time') else datetime.utcnow().timestamp(),
        "qname": qname.decode() if isinstance(qname, bytes) else qname,
        "qtype": dns.qd.qtype if dns.qd and hasattr(dns.qd, 'qtype') else None,
        "answers": answers,
        "txid": dns.id,
        "src_ip": ip.src if ip else None,
        "src_port": pkt.sport if hasattr(pkt, 'sport') else None,
        "raw": bytes(pkt) if hasattr(pkt, '__bytes__') else None
    }
    return event

def parse_pcap(pcap_path):
    LOGGER.info(f"Reading pcap {pcap_path}")
    pkts = rdpcap(pcap_path)
    events = []
    for pkt in pkts:
        ev = normalize_dns_packet(pkt)
        if ev:
            events.append(ev)
    return events

def sniff_live(interface, timeout=None, count=0, prn=None, filter_expr="udp port 53 or tcp port 53"):
    # prn should be a function that accepts a scapy packet
    pkts = sniff(iface=interface, timeout=timeout, count=count, filter=filter_expr, prn=prn)
    return pkts
