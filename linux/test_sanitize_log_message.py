import importlib
import sys
import types
import unittest

MODULES = ["dns_whitelist_daemon", "dns_whitelist_daemon_hardened"]


def _scapy_stub():
    scapy = types.ModuleType("scapy")
    scapy_all = types.ModuleType("scapy.all")
    for name in ("sniff", "DNSRR", "DNSQR", "IP", "UDP"):
        setattr(scapy_all, name, object())
    scapy.all = scapy_all
    return {"scapy": scapy, "scapy.all": scapy_all}


class SanitizeLogMessageTests(unittest.TestCase):
    def setUp(self):
        self._saved = dict(sys.modules)
        sys.modules.update(_scapy_stub())

    def tearDown(self):
        sys.modules.clear()
        sys.modules.update(self._saved)

    def test_whitespace_collapsed(self):
        for module_name in MODULES:
            with self.subTest(module=module_name):
                sanitizer = getattr(importlib.import_module(module_name),
                                    "sanitize_log_message")

                raw = "example  query\nwith\tmixed\t\n whitespace"
                sanitized = sanitizer(raw)

                self.assertEqual(sanitized, "example query with mixed whitespace")

    def test_length_truncated_with_ellipsis(self):
        for module_name in MODULES:
            with self.subTest(module=module_name):
                sanitizer = getattr(importlib.import_module(module_name),
                                    "sanitize_log_message")

                long_text = "x" * 600
                sanitized = sanitizer(long_text, max_length=64)

                self.assertEqual(len(sanitized), 64)
                self.assertTrue(sanitized.endswith("..."))
                self.assertTrue(sanitized.startswith("x" * (64 - 3)))


if __name__ == "__main__":
    unittest.main()
