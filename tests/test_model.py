import json
import os
import tempfile
import unittest

from arch_review.model import load_architecture, resources, ModelError

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLEAN = os.path.join(HERE, "examples", "arch_clean.json")


class TestLoad(unittest.TestCase):
    def test_load_ok(self):
        arch = load_architecture(CLEAN)
        self.assertEqual(arch["metadata"]["name"], "prd-webapp-clean")

    def test_rejects_bad_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("{not json")
            path = fh.name
        with self.assertRaises(ModelError):
            load_architecture(path)
        os.unlink(path)

    def test_rejects_missing_section(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"metadata": {}}, fh)
            path = fh.name
        with self.assertRaises(ModelError) as ctx:
            load_architecture(path)
        self.assertIn("network", str(ctx.exception))
        os.unlink(path)

    def test_rejects_missing_file(self):
        with self.assertRaises(OSError):
            load_architecture("/no/such/file.json")


class TestResources(unittest.TestCase):
    def test_flattens_all_kinds(self):
        arch = load_architecture(CLEAN)
        kinds = {k for k, _ in resources(arch)}
        for expected in ("vcn", "instance", "bucket", "db_system", "budget", "alarm"):
            self.assertIn(expected, kinds)


if __name__ == "__main__":
    unittest.main()
