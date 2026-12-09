import tempfile
import unittest
from pathlib import Path

from notes_audit_export import config
from notes_audit_export.scan import scan_tree
from tests.test_acceptance import _luhn_card


class AttachmentNames(unittest.TestCase):
    def _scan(self, body):
        d = Path(tempfile.mkdtemp())
        (d / "a.md").write_text(body)
        cfg = config.load(d / "none.toml")
        return scan_tree(d, cfg)

    def test_numeric_filename_is_not_a_card(self):
        # Instagram/Facebook-style image name whose middle run passes the Luhn check
        fs = self._scan(f"x\n\n[attachment: {_luhn_card().replace(' ', '')}_1234567890_n.jpg]\n")
        self.assertEqual([f for f in fs if f.kind == "payment_card"], [])

    def test_card_outside_attachment_still_caught(self):
        fs = self._scan(f"x\n\nVisa {_luhn_card()}\n")
        self.assertTrue([f for f in fs if f.kind == "payment_card"])

    def test_keyword_inside_attachment_name_still_caught(self):
        fs = self._scan("x\n\n[attachment: wifi password: Bluefin1997.txt]\n")
        self.assertTrue([f for f in fs if f.kind == "password"])


if __name__ == "__main__":
    unittest.main()
