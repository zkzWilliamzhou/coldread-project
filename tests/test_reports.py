from __future__ import annotations

import json
import unittest

from helpers import canonical_result, scan_fixture_tree
from coldread.report import human, jsonout, sarif


class TestReports(unittest.TestCase):
    def setUp(self):
        self.result = scan_fixture_tree("adversarial")

    def test_json_is_deterministic_and_has_no_absolute_paths(self):
        document = self.result.to_dict()
        self.assertEqual(jsonout.canonical(document), canonical_result(self.result))
        paths = [u["path"] for u in document["units"]]
        paths += [f["location"]["path"] for f in document["findings"]]
        self.assertTrue(paths)
        for path in paths:
            self.assertFalse(path.startswith("/"), path)
            self.assertFalse(".." in path.split("/"), path)
        self.assertNotIn("timestamp", json.dumps(document).lower())
        self.assertNotIn("generated_at", json.dumps(document).lower())

    def test_two_scans_are_byte_identical(self):
        self.assertEqual(canonical_result(self.result),
                         canonical_result(scan_fixture_tree("adversarial")))

    def test_sarif_is_valid_2_1_0(self):
        document = json.loads(sarif.render(self.result))
        self.assertEqual(document["version"], "2.1.0")
        run = document["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "coldread")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 14)
        self.assertEqual(len(run["results"]), len(self.result.findings))
        for item in run["results"]:
            self.assertIn("coldreadPrimary", item["partialFingerprints"])
            self.assertIn("uri", item["locations"][0]["physicalLocation"]["artifactLocation"])
            self.assertIn("decoder", item["properties"])

    def test_sarif_marks_suppressions(self):
        from coldread.core.policy import default_policy
        from coldread.core.scan import scan_tree
        from helpers import FIXTURES
        import os
        policy = default_policy()
        result = scan_tree(os.path.join(FIXTURES, "clean"), policy=policy)
        policy["suppressions"] = [{"fingerprint": f.fingerprint, "reason": "test"}
                                  for f in result.findings]
        result = scan_tree(os.path.join(FIXTURES, "clean"), policy=policy)
        document = json.loads(sarif.render(result))
        self.assertTrue(any("suppressions" in item for item in document["runs"][0]["results"]))

    def test_human_report_has_decision_and_limitations(self):
        text = human.render(self.result)
        self.assertIn("decision:", text)
        self.assertIn("limit:", text)
        self.assertIn("decoder :", text)
        self.assertNotIn("decision: safe", text.lower())
        self.assertNotIn('"status": "safe"', jsonout.render(self.result).lower())

    def test_every_rule_is_documented_in_tool(self):
        from coldread.core.model import RULES
        for rule_id, meta in RULES.items():
            for key in ("title", "severity", "confidence", "category", "explanation",
                        "remediation", "false_positives"):
                self.assertTrue(meta[key], "%s missing %s" % (rule_id, key))


if __name__ == "__main__":
    unittest.main()
