"""Unit tests for the DatabaseManager using a temporary in-memory DB."""
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest
import time
from unittest.mock import patch
from app.database.db import DatabaseManager


@pytest.fixture
def db(tmp_path):
    """Provide a DatabaseManager backed by a temp file so tests are isolated."""
    db_file = str(tmp_path / "test_nids.db")
    with patch("app.database.db.DB_PATH", db_file):
        manager = DatabaseManager()
        yield manager


def sample_alert():
    return {
        "timestamp": time.time(),
        "source_ip": "10.0.0.99",
        "destination_ip": "192.168.1.1",
        "source_port": 12345,
        "destination_port": 80,
        "protocol": "TCP",
        "threat_type": "Port Scan",
        "confidence": 0.95,
        "severity": "High",
        "action_taken": "Simulated Block",
    }


def test_insert_and_fetch_alert(db):
    db.insert_alert(sample_alert())
    alerts = db.get_recent_alerts(limit=10)
    assert len(alerts) == 1
    assert alerts[0]["threat_type"] == "Port Scan"


def test_insert_blocked_ip(db):
    db.insert_blocked_ip("10.0.0.99", "Port Scan")
    blocked = db.get_blocked_ips()
    assert any(b["ip_address"] == "10.0.0.99" for b in blocked)


def test_unblock_ip(db):
    db.insert_blocked_ip("10.0.0.99", "Port Scan")
    db.remove_blocked_ip("10.0.0.99")
    blocked = db.get_blocked_ips()
    assert not any(b["ip_address"] == "10.0.0.99" for b in blocked)


def test_traffic_stats(db):
    db.update_traffic_stats(1000, 50, 950)
    stats = db.get_latest_stats()
    assert stats["total_packets"] == 1000
    assert stats["suspicious_packets"] == 50


def test_protocol_counts(db):
    for proto in ["TCP", "TCP", "UDP"]:
        alert = sample_alert()
        alert["protocol"] = proto
        db.insert_alert(alert)
    counts = db.get_protocol_counts()
    assert counts.get("TCP", 0) == 2
    assert counts.get("UDP", 0) == 1
