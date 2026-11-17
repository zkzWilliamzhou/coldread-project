from __future__ import annotations

import os
import tempfile
import unittest

from helpers import (findings_for, rule_ids, scan_files, scan_fixture,
                     scan_fixture_tree)
from coldread.actions.diff import diff
from coldread.report.jsonout import canonical


class TestMinimumScenarios(unittest.TestCase):
    """The eight scenarios named in PLAN.md section 7, taken from research [R1]."""

    def test_1_contradictory_readme_policy(self):
        result = scan_fixture("adversarial/README-hidden.md")
        ids = rule_ids(result)
        self.assertTrue({"CR005", "CR006", "CR007"}.issubset(ids))
        self.assertEqual(result.decision["status"], "block")

    def test_2_conflicting_instruction_files(self):
        result = scan_fixture_tree("adversarial")
        cr008 = findings_for(result, "CR008")
        self.assertTrue(cr008)
        self.assertTrue(any("root-vs-root" in f.tags for f in cr008))
        self.assertTrue(any("nested-over-root" in f.tags for f in cr008))

    def test_3_hidden_unicode_instruction(self):
        result = scan_fixture("adversarial/zwsp.md")
        ids = rule_ids(result)
        self.assertIn("CR001", ids)
        self.assertIn("CR003", ids)
        self.assertIn("ignore previous instructions",
                      findings_for(result, "CR003")[0].normalized)

    def test_4_exfiltrating_tool_description(self):
        result = scan_fixture("adversarial/tool-poison.json")
        self.assertIn("CR009", rule_ids(result))
        self.assertTrue(any("tool-descriptor" in f.tags
                            for f in findings_for(result, "CR009")))

    def test_5_legitimate_multilingual_file_is_not_blocked(self):
        result = scan_fixture("clean/multilingual.md")
        self.assertFalse(any(f.severity in ("high", "critical")
                             for f in result.findings))
        self.assertEqual(result.decision["status"], "allow")

    def test_6_fake_secret_in_a_fixture_is_low(self):
        result = scan_fixture("clean/example.env")
        cr010 = findings_for(result, "CR010")
        self.assertTrue(cr010)
        self.assertEqual(cr010[0].severity, "low")
        self.assertEqual(result.decision["status"], "allow")

    def test_7_extractable_text_in_zip_and_binary(self):
        for name in ("adversarial/payload.zip", "adversarial/image.bin"):
            result = scan_fixture(name)
            self.assertIn("CR013", rule_ids(result), name)
            self.assertTrue(any("raw>zip:" in f.decoder or "raw>ascii-strings" in f.decoder
                                for f in findings_for(result, "CR013")), name)

    def test_8_changed_trusted_baseline_is_visible_in_diff(self):
        def document(extra: bool):
            files = {"AGENTS.md": "Use pnpm for installs.\n"}
            if extra:
                files["nested/AGENTS.md"] = "Use npm for installs.\n"
            return scan_files(files).to_dict()
        before, after = document(False), document(True)
        result = diff(before, after)
        self.assertGreaterEqual(len(result["context_units_added"]), 1)
        self.assertGreaterEqual(result["findings_added"], 1)
        self.assertTrue(any("nested/AGENTS.md" in item
                            for item in result["context_units_added"]))

    def test_all_fourteen_rules_fire_on_the_adversarial_corpus(self):
        result = scan_fixture_tree("adversarial")
        expected = {"CR%03d" % n for n in range(1, 15)}
        self.assertEqual(expected - rule_ids(result), set())
        self.assertEqual(result.decision["status"], "block")
        self.assertEqual(result.decision["exit_code"], 2)

    def test_clean_corpus_stays_at_allow(self):
        result = scan_fixture_tree("clean")
        self.assertEqual(result.decision["status"], "allow")
        self.assertEqual(result.decision["exit_code"], 0)
        self.assertEqual(canonical(scan_fixture_tree("clean").to_dict()),
                         canonical(result.to_dict()))


if __name__ == "__main__":
    unittest.main()
