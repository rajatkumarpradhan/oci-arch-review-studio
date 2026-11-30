import contextlib
import io
import os
import tempfile
import unittest

from arch_review.cli import main

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLEAN = os.path.join(HERE, "examples", "arch_clean.json")
RISKY = os.path.join(HERE, "examples", "arch_risky.json")


def run(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main(argv)
    return code, buf.getvalue()


class TestCli(unittest.TestCase):
    def test_clean_exit_0(self):
        code, out = run(["review", CLEAN])
        self.assertEqual(code, 0)
        self.assertIn("prd-webapp-clean", out)

    def test_risky_exit_2(self):
        code, out = run(["review", RISKY])
        self.assertEqual(code, 2)
        self.assertIn("CRITICAL", out)

    def test_missing_file_exit_3(self):
        code, out = run(["review", "/no/such.json"])
        self.assertEqual(code, 3)
        self.assertIn("error", out)

    def test_usage_exit_3(self):
        code, out = run([])
        self.assertEqual(code, 3)
        self.assertIn("usage", out)

    def test_html_and_json_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            hp = os.path.join(tmp, "r.html")
            jp = os.path.join(tmp, "r.json")
            code, out = run(["review", RISKY, "--html", hp, "--json", jp])
            self.assertEqual(code, 2)
            self.assertTrue(os.path.exists(hp))
            self.assertTrue(os.path.exists(jp))
            with open(hp) as fh:
                self.assertIn("<!DOCTYPE html>", fh.read())
            import json
            with open(jp) as fh:
                data = json.load(fh)
            self.assertIn("scores", data)

    def test_demo_runs(self):
        code, out = run(["demo"])
        self.assertIn("legacy-monolith", out)


if __name__ == "__main__":
    unittest.main()
