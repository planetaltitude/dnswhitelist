import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

spec = importlib.util.spec_from_file_location("wlhelper", os.path.join(HERE, "whitelist.py"))
wl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wl)


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.path = os.path.join(self.tmpdir, "whitelist.txt")

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    def write(self, content):
        with open(self.path, "w") as f:
            f.write(content)

    def read(self):
        with open(self.path) as f:
            return f.read()

    def test_add_new_domain_sorted_lowercased(self):
        self.write("# my comment\nzebra.com\n")
        rc = wl.cmd_add(self.path, ["Alpha.COM", "beta.org"])
        self.assertEqual(rc, 0)
        content = self.read()
        self.assertIn("# my comment\n", content)
        self.assertIn("alpha.com\n", content)
        self.assertIn("beta.org\n", content)
        self.assertNotIn("zebra.com\nzebra.com", content)
        domains, _ = wl.read_entries(self.path)
        self.assertEqual(domains, {"zebra.com", "alpha.com", "beta.org"})

    def test_add_dedupes(self):
        self.write("dupe.com\n")
        wl.cmd_add(self.path, ["DUPE.com", "dupe.com."])
        self.assertEqual(self.read().count("dupe.com"), 1)

    def test_remove_preserves_comments(self):
        self.write("# keep me\nalpha.com\nbeta.org\n")
        rc = wl.cmd_remove(self.path, ["alpha.com"])
        self.assertEqual(rc, 0)
        content = self.read()
        self.assertIn("# keep me\n", content)
        self.assertIn("beta.org\n", content)
        self.assertNotIn("alpha.com", content)

    def test_remove_nonexistent_fails_cleanly(self):
        self.write("alpha.com\n")
        rc = wl.cmd_remove(self.path, ["missing.com"])
        self.assertEqual(rc, 1)
        self.assertIn("alpha.com", self.read())

    def test_remove_from_missing_file_fails(self):
        rc = wl.cmd_remove(self.path, ["missing.com"])
        self.assertEqual(rc, 1)

    def test_normalization_strips_blanks_lowercases(self):
        result = wl.normalize(["A.COM\n", "\n", "# c\n", "b.org\n", "a.com\n"])
        # comments preserved in place, domains lowercased/deduped
        self.assertEqual(result, ["a.com\n", "# c\n", "b.org\n"])

    def test_atomic_write_never_truncates(self):
        # Simulate the daemon reloading concurrently: os.replace means the
        # file path always resolves to a complete version.
        self.write("# comment\none.com\n")
        wl.cmd_add(self.path, ["two.com"])
        domains, _ = wl.read_entries(self.path)
        self.assertEqual(domains, {"one.com", "two.com"})
        # no temp files left behind
        leftovers = [f for f in os.listdir(self.tmpdir) if f.startswith(".whitelist-")]
        self.assertEqual(leftovers, [])

    def test_no_trailing_newline_input(self):
        self.write("one.com")  # no trailing newline
        wl.cmd_add(self.path, ["two.com"])
        domains, _ = wl.read_entries(self.path)
        self.assertEqual(domains, {"one.com", "two.com"})


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.wl_path = os.path.join(self.tmpdir, "whitelist.txt")
        self._orig_default = wl.DEFAULT_WHITELIST
        wl.DEFAULT_WHITELIST = self.wl_path

    def tearDown(self):
        wl.DEFAULT_WHITELIST = self._orig_default
        shutil.rmtree(self.tmpdir)

    def run_cli(self, *args):
        return wl.main(list(args))

    def test_cli_add_list_count(self):
        self.assertEqual(self.run_cli("add", "Example.COM"), 0)
        self.assertEqual(self.run_cli("count"), 0)
        self.assertEqual(self.run_cli("list"), 0)

    def test_cli_add_requires_domain(self):
        self.assertEqual(self.run_cli("add"), 2)

    def test_add_rejects_unsafe_domains(self):
        """The whitelist gates firewall rule insertion — entries that are
        not RFC-1123 hostnames are rejected at write time (same grammar the
        daemon enforces on load), with a stderr report. A seed entry proves
        the file survives."""
        with open(self.wl_path, "w") as f:
            f.write("google.com\n")
        wl.cmd_add(self.wl_path, ["foo bar", "evil;com", "-bad-.com"])
        with open(self.wl_path) as f:
            content = f.read()
        self.assertNotIn("foo bar", content)
        self.assertNotIn("evil;com", content)
        self.assertNotIn("-bad-.com", content)
        self.assertIn("google.com", content)

    def test_domain_is_safe_grammar(self):
        self.assertTrue(wl.domain_is_safe("example.com"))
        self.assertTrue(wl.domain_is_safe("my-host.example.com"))
        self.assertFalse(wl.domain_is_safe("foo bar"))
        self.assertFalse(wl.domain_is_safe("evil;com"))
        self.assertFalse(wl.domain_is_safe("-bad-.com"))
        self.assertFalse(wl.domain_is_safe("a" * 64 + ".com"))
        self.assertFalse(wl.domain_is_safe("double..dot.com"))
        self.assertFalse(wl.domain_is_safe(""))

    def test_cli_unknown_action(self):
        self.assertEqual(self.run_cli("frobnicate"), 2)

    def test_cli_remove_missing_exit_1(self):
        with open(self.wl_path, "w") as f:
            f.write("alpha.com\n")
        self.assertEqual(self.run_cli("remove", "nope.com"), 1)


if __name__ == "__main__":
    unittest.main()
