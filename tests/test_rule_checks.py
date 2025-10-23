import pytest
from src.checks import ttl_anomaly, rule_engine

def test_ttl_anomaly_low():
    assert ttl_anomaly(5) is True

def test_ttl_anomaly_ok():
    assert ttl_anomaly(300) is False

def test_rule_engine_basic_safe():
    ev = {
        "timestamp": 0,
        "qname": "example.com",
        "answers": [{"rdata": "93.184.216.34", "ttl": 300, "type": "A"}],
        "txid": 0x1234,
        "src_ip": None
    }
    verdict, reasons, evidence = rule_engine(ev, do_crosscheck=False)
    # Without crosscheck, if there are answers and no reasons, verdict should be SAFE
    assert verdict in ("SAFE", "UNKNOWN")
