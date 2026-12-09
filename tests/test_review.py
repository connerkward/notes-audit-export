"""The decisions store holds human judgments: never lose them."""
import json
import tempfile
import unittest
from pathlib import Path

from notes_audit_export import config, review


class DecisionsStore(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.f = self.d / "decisions.json"

    def test_set_clear_and_backup(self):
        review.set_decision("abc", "redact", self.f)
        review.set_decision("x-coredata://S/ICNote/p1", "exclude", self.f)
        self.assertEqual(review.load_decisions(self.f), {"abc": "redact", "x-coredata://S/ICNote/p1": "exclude"})
        review.set_decision("abc", None, self.f)
        self.assertEqual(review.load_decisions(self.f), {"x-coredata://S/ICNote/p1": "exclude"})
        self.assertEqual(json.loads(self.f.with_suffix(".json.bak").read_text())["abc"], "redact")

    def test_corrupt_file_refuses_and_quarantines(self):
        self.f.write_text("{not json")
        with self.assertRaises(RuntimeError):
            review.load_decisions(self.f)
        self.assertTrue(list(self.d.glob("decisions.json.corrupt-*")))
        self.assertEqual(self.f.read_text(), "{not json")  # original left in place, never overwritten

    def test_config_merges_decisions_beside_config(self):
        review.set_decision("fid123", "allowlist", self.f)
        cfg = config.load(self.d / "notes-export.toml")
        self.assertEqual(cfg["decisions"]["fid123"], "allowlist")


if __name__ == "__main__":
    unittest.main()
