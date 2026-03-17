"""Unit tests for the feature extraction pipeline."""
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import time
import pytest
from app.features.extractor import FeatureExtractor


@pytest.fixture
def extractor():
    return FeatureExtractor()


def make_packet(src_ip="10.0.0.1", dst_port=80, protocol="TCP", flags="S", length=100):
    return {
        "timestamp": time.time(),
        "src_ip": src_ip,
        "dst_ip": "192.168.1.1",
        "src_port": 54321,
        "dst_port": dst_port,
        "protocol": protocol,
        "length": length,
        "tcp_flags": flags,
    }


def test_basic_feature_keys(extractor):
    features = extractor.extract_features(make_packet())
    required = ["src_ip", "dst_ip", "protocol", "length", "packet_rate",
                "unique_dst_ports", "syn_count", "total_bytes"]
    for key in required:
        assert key in features, f"Missing feature key: {key}"


def test_protocol_encoding(extractor):
    assert extractor.extract_features(make_packet(protocol="TCP"))["protocol"] == 0
    assert extractor.extract_features(make_packet(protocol="UDP"))["protocol"] == 1
    assert extractor.extract_features(make_packet(protocol="ICMP"))["protocol"] == 2
    assert extractor.extract_features(make_packet(protocol="OTHER"))["protocol"] == 3


def test_syn_count_increments(extractor):
    for _ in range(5):
        extractor.extract_features(make_packet(flags="S"))
    features = extractor.extract_features(make_packet(flags="S"))
    assert features["syn_count"] >= 5


def test_unique_dst_ports(extractor):
    ports = [80, 443, 22, 8080, 3306]
    for p in ports:
        extractor.extract_features(make_packet(dst_port=p))
    features = extractor.extract_features(make_packet(dst_port=9999))
    assert features["unique_dst_ports"] >= len(ports)


def test_packet_rate_grows(extractor):
    for _ in range(10):
        extractor.extract_features(make_packet())
    features = extractor.extract_features(make_packet())
    assert features["packet_rate"] >= 10
