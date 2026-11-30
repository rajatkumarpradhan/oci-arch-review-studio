import copy
import os
import unittest

from arch_review.model import load_architecture
from arch_review.rules import review, PILLARS

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLEAN = os.path.join(HERE, "examples", "arch_clean.json")
RISKY = os.path.join(HERE, "examples", "arch_risky.json")


def clean():
    return load_architecture(CLEAN)


def risky():
    return load_architecture(RISKY)


def rule_ids(findings):
    return {f.rule for f in findings}


class TestCleanArch(unittest.TestCase):
    def test_no_critical_or_high(self):
        findings, _ = review(clean())
        self.assertFalse([f for f in findings if f.severity in ("CRITICAL", "HIGH")])

    def test_scores_high(self):
        _, scores = review(clean())
        for pillar in PILLARS:
            self.assertGreaterEqual(scores[pillar], 80, pillar)

    def test_pillars_complete(self):
        _, scores = review(clean())
        self.assertEqual(set(scores), set(PILLARS))


class TestRiskyArch(unittest.TestCase):
    def test_security_rules_fire(self):
        findings, _ = review(risky())
        ids = rule_ids(findings)
        for r in ("WAR-S001", "WAR-S002", "WAR-S003", "WAR-S004", "WAR-S006", "WAR-S007"):
            self.assertIn(r, ids)

    def test_reliability_rules_fire(self):
        findings, _ = review(risky())
        ids = rule_ids(findings)
        for r in ("WAR-R001", "WAR-R002", "WAR-R003", "WAR-R004", "WAR-R005", "WAR-R006"):
            self.assertIn(r, ids)

    def test_cost_rules_fire(self):
        findings, _ = review(risky())
        ids = rule_ids(findings)
        for r in ("WAR-C001", "WAR-C003", "WAR-C004", "WAR-C005", "WAR-C006"):
            self.assertIn(r, ids)

    def test_operations_rules_fire(self):
        findings, _ = review(risky())
        ids = rule_ids(findings)
        for r in ("WAR-O002", "WAR-O003", "WAR-O005", "WAR-O006"):
            self.assertIn(r, ids)

    def test_performance_rules_fire(self):
        findings, _ = review(risky())
        ids = rule_ids(findings)
        for r in ("WAR-P001", "WAR-P002", "WAR-P003", "WAR-P004", "WAR-P006"):
            self.assertIn(r, ids)

    def test_security_score_crashes(self):
        _, scores = review(risky())
        self.assertEqual(scores["Security"], 0)

    def test_findings_sorted_by_severity(self):
        findings, _ = review(risky())
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        seq = [order[f.severity] for f in findings]
        self.assertEqual(seq, sorted(seq))

    def test_every_finding_has_fix(self):
        findings, _ = review(risky())
        for f in findings:
            self.assertTrue(f.fix, f.rule)


class TestEdgeCases(unittest.TestCase):
    def test_empty_inventory_is_clean_but_flagged(self):
        arch = clean()
        for section in ("network", "compute", "storage", "database"):
            for key in list(arch[section]):
                arch[section][key] = []
        arch["governance"]["budgets"] = [{"name": "b", "alert_rule": True}]
        findings, scores = review(arch)
        self.assertFalse([f for f in findings if f.severity == "CRITICAL"])

    def test_budget_without_alert_flagged(self):
        arch = clean()
        arch["governance"]["budgets"] = [{"name": "no-alarm-budget", "alert_rule": False}]
        findings, _ = review(arch)
        self.assertIn("WAR-C002", rule_ids(findings))

    def test_public_bucket_is_critical(self):
        arch = clean()
        arch["storage"]["buckets"][0]["public"] = True
        findings, _ = review(arch)
        s001 = [f for f in findings if f.rule == "WAR-S001"]
        self.assertEqual(len(s001), 1)
        self.assertEqual(s001[0].severity, "CRITICAL")

    def test_open_ssh_detected_only_for_world_source(self):
        arch = clean()
        sl = arch["network"]["vcns"][0]["security_lists"][0]
        sl["ingress"].append({"source": "10.9.0.0/16", "ports": [22]})
        findings, _ = review(arch)
        self.assertNotIn("WAR-S002", rule_ids(findings))
        sl["ingress"].append({"source": "0.0.0.0/0", "ports": [22]})
        findings, _ = review(arch)
        self.assertIn("WAR-S002", rule_ids(findings))

    def test_single_ad_flagged(self):
        arch = clean()
        for inst in arch["compute"]["instances"]:
            inst["availability_domain"] = "AD-1"
        findings, _ = review(arch)
        self.assertIn("WAR-R005", rule_ids(findings))

    def test_owner_present_avoids_o006(self):
        findings, _ = review(clean())
        self.assertNotIn("WAR-O006", rule_ids(findings))


if __name__ == "__main__":
    unittest.main()
