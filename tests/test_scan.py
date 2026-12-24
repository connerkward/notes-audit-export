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


class PasswordManagerExport(unittest.TestCase):
    def _kinds(self, body):
        d = Path(tempfile.mkdtemp())
        (d / "a.md").write_text(body)
        return {f.kind for f in scan_tree(d, config.load(d / "none.toml"))}

    def test_csv_header_caught(self):
        self.assertIn("password_manager_export", self._kinds("x\n\nname,url,username,password,totp\na,b,c,d,e\n"))

    def test_design_prose_not_caught(self):
        body = "x\n\n* Auth -> generate random salt, hash password, store in db with username as key.\n"
        self.assertNotIn("password_manager_export", self._kinds(body))


class SecurityAnswers(unittest.TestCase):
    """NAE-3: security-question answers with and without a cue word (synthetic values)."""
    POS = [
        ("first pet was Quillfeather", "Quillfeather"),
        ("first pet was Quillfeather (security q for amex)", "Quillfeather"),
        ("mom's maiden name Ostrowicz", "Ostrowicz"),
        ("my first car was a Zephyrmobile, bought it used", "Zephyrmobile"),
        ("grew up on Vexmoor Road until I was 12", "Vexmoor Road"),
        ("childhood best friend Thaddeus", "Thaddeus"),
        ("favorite teacher was Mrs. Quenby", "Quenby"),
        ("city where my parents met: Blyxford", "Blyxford"),
        ("high school mascot was the Gryphlets", "Gryphlets"),
        ("Bank secret q - first car? Zephyrmobile", "Zephyrmobile"),
        ("Mother's maiden name? Ostrowicz", "Ostrowicz"),
        ("BFF in 3rd grade was Thaddeus", "Thaddeus"),
        ("best friend from kindergarten: Thaddeus", "Thaddeus"),
        ("best teacher I ever had: Mr. Quenby", "Quenby"),
        ("family dog growing up was Quillfeather (bank uses this)", "Quillfeather"),
        ("the street I lived on as a kid - Vexmoor Ave", "Vexmoor Ave"),
        ("mother's maiden: Ostrowicz", "Ostrowicz"),
        ("Quillfeather was my first pet's name, a beagle", "Quillfeather"),
    ]
    NEG = [
        "Set up security questions for the new bank account this weekend.",
        "Our first pet together will probably be a rescue cat.",
        "My first car was a nightmare, broke down every winter.",
        "Grandma asked about her maiden name for the family tree project.",
        "I grew up on the east coast and still miss the fall.",
        "Lunch with my childhood best friend next Thursday.",
        "Write a thank-you card to my favorite teacher from middle school.",
        "My parents met in college, at a dorm party.",
        "Lunch with my childhood best friend The day after.",
        "Dinner with my BFF Thaddeus on Saturday.",
        "Best teacher training programs in California.",
        "The family dog needs his shots.",
        "That was my first car, a nightmare.",
    ]

    def _secq(self, line):
        from notes_audit_export.scan.structural import scan_text
        text = f"x\n\n{line}\n"
        return [text[s:e] for s, e, kind, _, _ in scan_text(text, {}) if kind == "security_answer"]

    def test_answers_caught_with_and_without_cue(self):
        for line, value in self.POS:
            with self.subTest(line=line):
                self.assertIn(value, " ".join(self._secq(line)))

    def test_topic_mentions_without_an_answer_not_caught(self):
        for line in self.NEG:
            with self.subTest(line=line):
                self.assertEqual(self._secq(line), [])

    def test_category_toggle_off(self):
        from notes_audit_export.scan.structural import scan_text
        hits = scan_text("x\n\nfirst pet was Quillfeather\n", {"security_answers": False})
        self.assertFalse([h for h in hits if h[2] == "security_answer"])

    def test_bare_fact_reaches_the_llm_sweep(self):
        from notes_audit_export.model import SWEEP_CUES
        for line in ("childhood best friend Thaddeus", "grew up on Vexmoor Road", "high school mascot was the Gryphlets",
                     "my parents met in Blyxford", "favourite teacher Mr. Quenby"):
            with self.subTest(line=line):
                self.assertTrue(SWEEP_CUES.search(line))


if __name__ == "__main__":
    unittest.main()
