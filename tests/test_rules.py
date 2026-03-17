"""Unit tests for the rule-based detection engine."""
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest
from app.detection.rules import RuleEngine


@pytest.fixture
def engine():
    return RuleEngine()


def test_normal_traffic(engine):
    features = {"unique_dst_ports": 2, "syn_count": 1, "packet_rate": 5}
    threat, severity, conf = engine.evaluate(features)
    assert threat == "Normal"
    assert severity == "Low"


def test_port_scan_detection(engine):
    features = {"unique_dst_ports": 25, "syn_count": 5, "packet_rate": 30}
    threat, severity, conf = engine.evaluate(features)
    assert threat == "Port Scan"
    assert severity == "High"
    assert conf >= 0.9


def test_syn_flood_detection(engine):
    features = {"unique_dst_ports": 1, "syn_count": 60, "packet_rate": 60}
    threat, severity, conf = engine.evaluate(features)
    assert threat == "SYN Flood"
    assert severity == "High"


def test_dos_detection(engine):
    features = {"unique_dst_ports": 1, "syn_count": 0, "packet_rate": 200}
    threat, severity, conf = engine.evaluate(features)
    assert threat == "DoS / Flood"
    assert severity == "Medium"
