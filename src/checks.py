"""
Rule engine and heuristics:
- is_authoritative_source: check if src_ip is in authoritative NS ips for qname
- ttl_anomaly: very simple heuristics
- verdict_engine: combine checks and cross-check results to produce verdict + reasons
"""

from .crosscheck import get_authoritative_ns, resolve_ns_ips, query_authoritative, majority_answers
from .utils import LOGGER, TRUSTED_RESOLVERS, VALIDATING_RESOLVER
import dns.resolver
import dns.message
import dns.query
import dns.exception

def ttl_anomaly(ttl):
    """
    Simple TTL anomaly detection rules:
    - TTL < 10 is suspicious
    - TTL very large (> 7 days) is suspicious for some use-cases
    """
    if ttl is None:
        return False
    try:
        ttl = int(ttl)
    except Exception:
        return False
    if ttl < 10:
        return True
    if ttl > 7*24*3600:
        return True
    return False

def is_from_authoritative(src_ip, qname):
    try:
        ns_names = get_authoritative_ns(qname)
        if not ns_names:
            return False, [], []
        ns_ips = resolve_ns_ips(ns_names)
        return src_ip in ns_ips, ns_names, ns_ips
    except Exception as e:
        LOGGER.debug(f"is_from_authoritative error: {e}")
        return False, [], []

def dnssec_presence(qname):
    """
    Detect whether the domain has RRSIG records (presence of DNSSEC signing).
    Returns: ("unsigned"|"signed"|"validation_failed"|"validation_ok"|"unknown", details)
    For simplicity: we detect presence of RRSIG via resolver. Full validation requires trust anchors.
    """
    try:
        answers = dns.resolver.resolve(qname, 'RRSIG', lifetime=3)
        if answers.rrset is not None:
            return "signed", f"{len(answers)} RRSIG records"
    except dns.resolver.NoAnswer:
        return "unsigned", "no RRSIG"
    except dns.resolver.NXDOMAIN:
        return "unsigned", "NXDOMAIN"
    except Exception as e:
        return "unknown", f"error: {e}"
    return "unsigned", "no RRSIG"

def rule_engine(event, do_crosscheck=True):
    """
    event: normalized event (from parser) or dict with fields:
      qname, answers (list of rdata dicts), txid, src_ip, src_port
    do_crosscheck: whether to call authoritative queries (slow)
    Returns: verdict, reasons (list), evidence (dict)
    """
    reasons = []
    evidence = {}
    qname = event.get("qname")
    answers = [a.get("rdata") for a in event.get("answers", []) if a.get("rdata")]
    src_ip = event.get("src_ip")
    # 1) check authoritative source
    is_auth, ns_names, ns_ips = is_from_authoritative(src_ip, qname) if src_ip and qname else (False, [], [])
    evidence['is_from_authoritative'] = is_auth
    evidence['authoritative_names'] = ns_names
    evidence['authoritative_ips'] = ns_ips
    if not is_auth:
        reasons.append("response_not_from_authoritative_source")
    # 2) TTL anomalies
    ttls = [a.get("ttl") for a in event.get("answers", []) if a.get("ttl") is not None]
    ttl_flags = [ttl_anomaly(t) for t in ttls]
    if any(ttl_flags):
        reasons.append("ttl_anomaly")
        evidence['ttls'] = ttls
    # 3) DNSSEC presence
    dnssec_status, dnssec_details = dnssec_presence(qname) if qname else ("unknown", "")
    evidence['dnssec_status'] = dnssec_status
    if dnssec_status == "signed":
        # presence of DNSSEC recorded
        reasons.append("dnssec_signed")
    # 4) cross-check with authoritative answers (if requested)
    authoritative_map = {}
    majority = set()
    counts = {}
    if do_crosscheck and qname:
        authoritative_map = query_authoritative(qname, 'A')
        majority, counts = majority_answers(authoritative_map)
        evidence['authoritative_answers_map'] = authoritative_map
        evidence['authoritative_majority'] = list(majority)
        evidence['authoritative_counts'] = counts
        # compare captured answers vs majority
        captured_set = set(answers)
        if majority:
            # if none of captured answers in majority -> suspicious
            if not (captured_set & majority):
                reasons.append("captured_differs_from_authoritative_majority")
        else:
            reasons.append("no_authoritative_answers")
    # final verdict heuristics
    if "captured_differs_from_authoritative_majority" in reasons and not is_auth:
        verdict = "SPOOFED"
    elif "captured_differs_from_authoritative_majority" in reasons:
        verdict = "POTENTIAL_SPOOF"
    elif "response_not_from_authoritative_source" in reasons and answers:
        verdict = "POTENTIAL_SPOOF"
    elif answers and not reasons:
        verdict = "SAFE"
    else:
        verdict = "UNKNOWN"
    return verdict, reasons, evidence
