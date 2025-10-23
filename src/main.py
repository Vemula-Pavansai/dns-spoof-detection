#!/usr/bin/env python3
"""
CLI entrypoint.
Modes:
 - pcap <path>         : parse pcap file and run rule engine on each DNS response
 - check-file <path>   : active-check mode: resolve each host, cross-check with authoritative NS
 - sniff               : live sniffing mode (requires root), minimal demonstration
"""

import argparse
import sys
from .parser import parse_pcap, normalize_dns_packet, sniff_live
from .checks import rule_engine
from .storage import init_db, save_event, export_csv
from .crosscheck import query_authoritative
from .utils import LOGGER
import dns.resolver
import time

def handle_pcap(args):
    events = parse_pcap(args.pcap)
    init_db()
    for ev in events:
        verdict, reasons, evidence = rule_engine(ev, do_crosscheck=True)
        save_event(ev, verdict, reasons, evidence)
        print(f"{ev.get('qname')} -> {verdict} | reasons={reasons}")
    if args.export:
        export_csv(args.export)

def active_check_file(args):
    hosts = []
    with open(args.file) as f:
        for l in f:
            l = l.strip()
            if l:
                hosts.append(l)
    init_db()
    for h in hosts:
        try:
            answers = dns.resolver.resolve(h, 'A', lifetime=4)
            ev = {
                "timestamp": time.time(),
                "qname": h,
                "answers": [{"rdata": r.to_text(), "ttl": getattr(r, 'ttl', None), "type": "A"} for r in answers],
                "txid": None,
                "src_ip": None
            }
        except Exception as e:
            LOGGER.info(f"Resolve failed for {h}: {e}")
            ev = {"timestamp": time.time(), "qname": h, "answers": [], "txid": None, "src_ip": None}
        # do crosscheck inside rule_engine (it will query authoritative)
        verdict, reasons, evidence = rule_engine(ev, do_crosscheck=True)
        save_event(ev, verdict, reasons, evidence)
        print(f"{h} -> {verdict} | reasons={reasons}")
    if args.output:
        export_csv(args.output)

def sniff_mode(args):
    # minimal live sniff: we capture packets for duration and run checks for each
    init_db()
    captured = []
    def onpkt(pkt):
        ev = normalize_dns_packet(pkt)
        if not ev:
            return
        verdict, reasons, evidence = rule_engine(ev, do_crosscheck=True)
        save_event(ev, verdict, reasons, evidence)
        print(f"[sniff] {ev.get('qname')} -> {verdict} | reasons={reasons}")
    print(f"Listening on interface {args.interface} for {args.duration} seconds (ctrl-C to stop)")
    sniff_live(args.interface, timeout=args.duration, prn=onpkt)
    print("Sniff complete")

def main():
    parser = argparse.ArgumentParser(prog="dns-spoof-detector")
    sub = parser.add_subparsers(dest="cmd")
    pcap_parser = sub.add_parser("pcap", help="Parse a pcap file and run detections")
    pcap_parser.add_argument("pcap", help="PCAP file path")
    pcap_parser.add_argument("--export", help="Export CSV path", default=None)

    check_parser = sub.add_parser("check-file", help="Resolve hosts from file and cross-check")
    check_parser.add_argument("file", help="File with hostnames (one per line)")
    check_parser.add_argument("--output", help="CSV output path", default=None)

    sniff_parser = sub.add_parser("sniff", help="Live sniff on interface (root required)")
    sniff_parser.add_argument("--interface", required=True, help="Interface to sniff (e.g., eth0)")
    sniff_parser.add_argument("--duration", type=int, default=30, help="Seconds to sniff")

    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        sys.exit(1)
    if args.cmd == "pcap":
        handle_pcap(args)
    elif args.cmd == "check-file":
        active_check_file(args)
    elif args.cmd == "sniff":
        sniff_mode(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
