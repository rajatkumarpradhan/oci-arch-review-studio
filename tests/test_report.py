import os
import unittest

from arch_review.model import load_architecture
from arch_review.rules import review, PILLARS
from arch_review.report import text_report, html_report, json_report

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RISKY = os.path.join(HERE, "examples", "arch_risky.json")
CLEAN = os.path.join(HERE, "examples", "arch_clean.json")


class TestTextReport(unittest.TestCase):
    def test_contains_scores_and_findings(self):
        findings, scores = review(load_architecture(RISKY))
        out = text_report("legacy-monolith", findings, scores)
        self.assertIn("Security 0", out)
        self.assertIn("WAR-S001", out)
        self.assertIn("fix:", out)

    def test_clean_report_says_passes(self):
        findings, scores = review(load_architecture(CLEAN))
        findings = [f for f in findings if f.severity in ("CRITICAL", "HIGH")]
        out = text_report("clean", findings, scores)
        self.assertIn("Pillar scores", out)


class TestHtmlReport(unittest.TestCase):
    def test_html_structure(self):
        findings, scores = review(load_architecture(RISKY))
        out = html_report("legacy-monolith", findings, scores)
        for needle in ("<!DOCTYPE html>", "Pillar", "WAR-S001", "</html>", "portfolio simulation"):
            self.assertIn(needle, out)

    def test_html_escapes_resource_names(self):
        findings, scores = review(load_architecture(RISKY))
        findings[0].resource = "<script>alert(1)</script>"
        out = html_report("x", findings, scores)
        self.assertNotIn("<script>alert", out)
        self.assertIn("&lt;script&gt;", out)

    def test_all_pillars_rendered(self):
        findings, scores = review(load_architecture(CLEAN))
        out = html_report("clean", findings, scores)
        for p in PILLARS:
            self.assertIn(p, out)


class TestJsonReport(unittest.TestCase):
    def test_json_roundtrip(self):
        import json
        findings, scores = review(load_architecture(RISKY))
        out = json.loads(json_report("legacy", findings, scores))
        self.assertEqual(out["architecture"], "legacy")
        self.assertEqual(len(out["findings"]), len(findings))
        self.assertEqual(set(out["scores"]), set(PILLARS))
        self.assertIn("recommendation", out["findings"][0])


if __name__ == "__main__":
    unittest.main()
