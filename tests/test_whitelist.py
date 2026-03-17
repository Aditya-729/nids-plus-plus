"""Unit tests for the WhitelistManager."""
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.response.whitelist import WhitelistManager


def test_localhost_always_safe():
    wl = WhitelistManager()
    assert wl.is_safe("127.0.0.1")
    assert wl.is_safe("127.0.0.2")
    assert wl.is_safe("::1")


def test_configured_ips_are_safe():
    wl = WhitelistManager()
    # 192.168.1.1 and 8.8.8.8 are in default WHITELIST_IPS
    assert wl.is_safe("192.168.1.1")
    assert wl.is_safe("8.8.8.8")


def test_unknown_ip_not_safe():
    wl = WhitelistManager()
    assert not wl.is_safe("10.0.0.99")


def test_dynamic_add_remove():
    wl = WhitelistManager()
    wl.add_to_whitelist("10.0.0.50")
    assert wl.is_safe("10.0.0.50")
    wl.remove_from_whitelist("10.0.0.50")
    assert not wl.is_safe("10.0.0.50")


def test_cannot_remove_hardcoded_ip():
    wl = WhitelistManager()
    result = wl.remove_from_whitelist("127.0.0.1")
    # 127.0.0.1 is protected by the is_safe localhost check, not in WHITELIST_IPS list
    # remove_from_whitelist only removes dynamically added IPs not in WHITELIST_IPS
    assert wl.is_safe("127.0.0.1")
