"""
Cross-checker: query authoritative nameservers directly and collect A answers.
Uses dnspython to find authoritative NS and query them directly (UDP).
"""

import dns.resolver
import dns.name
import dns.message
import dns.query
import dns.exception
from .utils import LOGGER

def get_authoritative_ns(qname):
    """
    Walk upward until NS records found.
    Returns list of NS names (strings).
    """
    name = dns.name.from_text(qname)
    origin = name
    while True:
        try:
            answers = dns.resolver.resolve(origin.to_text(), 'NS', lifetime=5)
            ns = [rdata.to_text() for rdata in answers]
            LOGGER.debug(f"Found NS for {origin}: {ns}")
            return ns
        except dns.resolver.NXDOMAIN:
            LOGGER.debug(f"NXDOMAIN for {origin}")
            return []
        except Exception:
            # try parent
            if origin == dns.name.root:
                return []
            origin = origin.parent()

def resolve_ns_ips(ns_names):
    ips = []
    for ns in ns_names:
        try:
            # strip trailing dot if present
            ns_n = ns.rstrip(".")
            a = dns.resolver.resolve(ns_n, 'A', lifetime=3)
            for r in a:
                ips.append(r.to_text())
            a6 = dns.resolver.resolve(ns_n, 'AAAA', lifetime=3)
            for r in a6:
                ips.append(r.to_text())
        except Exception as e:
            LOGGER.debug(f"Could not resolve NS {ns}: {e}")
    return ips

def query_authoritative(qname, qtype='A'):
    """
    Query each authoritative NS IP directly and return mapping ns_ip -> list of rdata answers.
    """
    ns_names = get_authoritative_ns(qname)
    ns_ips = resolve_ns_ips(ns_names)
    results = {}
    for ip in ns_ips:
        try:
            q = dns.message.make_query(qname, qtype)
            resp = dns.query.udp(q, ip, timeout=3)
            answers = []
            if resp.answer:
                for rr in resp.answer:
                    if rr.rdtype == dns.rdatatype.from_text(qtype):
                        for item in rr.items:
                            # A record item has attribute 'address'
                            addr = getattr(item, 'address', str(item))
                            answers.append(addr)
            results[ip] = answers
        except dns.exception.DNSException as e:
            LOGGER.debug(f"Query to {ip} failed: {e}")
            results[ip] = []
        except Exception as e:
            LOGGER.debug(f"Query to {ip} exception: {e}")
            results[ip] = []
    return results

def majority_answers(results):
    """
    results: dict ns_ip -> [answers]
    returns (majority_set, counts) where majority_set is set of rdata seen most often
    """
    count = {}
    for ns, answers in results.items():
        for a in answers:
            count[a] = count.get(a, 0) + 1
    if not count:
        return set(), {}
    # compute max
    maxc = max(count.values())
    majority = {k for k, v in count.items() if v == maxc}
    return majority, count
