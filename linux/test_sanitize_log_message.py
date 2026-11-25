import importlib
import sys
import types
import pytest

MODULES = ["dns_whitelist_daemon", "dns_whitelist_daemon_hardened"]


@pytest.fixture(autouse=True)
def stub_scapy(monkeypatch):
    scapy = types.ModuleType("scapy")
    scapy_all = types.ModuleType("scapy.all")
    for name in ("sniff", "DNSRR", "DNSQR", "IP", "UDP"):
        setattr(scapy_all, name, object())
    scapy.all = scapy_all
    monkeypatch.setitem(sys.modules, "scapy", scapy)
    monkeypatch.setitem(sys.modules, "scapy.all", scapy_all)
    yield


@pytest.mark.parametrize("module_name", MODULES)
def test_whitespace_collapsed(module_name):
    module = importlib.import_module(module_name)
    sanitizer = getattr(module, "sanitize_log_message")

    raw = "example  query\nwith\tmixed\t\n whitespace"
    sanitized = sanitizer(raw)

    assert sanitized == "example query with mixed whitespace"


@pytest.mark.parametrize("module_name", MODULES)
def test_length_truncated_with_ellipsis(module_name):
    module = importlib.import_module(module_name)
    sanitizer = getattr(module, "sanitize_log_message")

    long_text = "x" * 600
    sanitized = sanitizer(long_text, max_length=64)

    assert len(sanitized) == 64
    assert sanitized.endswith("...")
    assert sanitized.startswith("x" * (64 - 3))
