"""Safety properties of the model layer, with the LLM stubbed (no models needed)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from notes_audit_export import config, model, pipeline
from notes_audit_export.scan import ScannerError, _mk
from notes_audit_export.scan.structural import HIGH, MEDIUM
from tests.test_acceptance import _flags, _note


class FakeLLM:
    def __init__(self, verdict="not_secret", sweep_items=()):
        self.verdict, self.items, self.calls, self.model = verdict, list(sweep_items), 0, "fake"
        self.seen = []

    def judge(self, excerpt, kind):
        self.seen.append(excerpt)
        return self.verdict

    def sweep(self, chunk):
        return self.items


def _cfg(tmp: Path):
    cfg = config.load(tmp / "none.toml")
    cfg["paths"].update(quarantine=tmp / "q", release=tmp / "out", log=tmp / "runs.log")
    cfg["model"].update(gliner=False, adjudicator="fake", sweep=True)
    return cfg


class ModelLayer(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cfg = _cfg(self.tmp)
        self._orig = model.LLM

    def tearDown(self):
        model.LLM = self._orig

    def _use(self, fake):
        model.LLM = lambda cfg, m=None: fake

    def test_endpoint_must_be_loopback(self):
        self.cfg["model"]["endpoint"] = "http://10.0.0.5:1234/v1"
        with self.assertRaises(ScannerError):
            self._orig(self.cfg)

    def test_adjudicator_cannot_dismiss_high_or_scanner_findings(self):
        fake = FakeLLM("not_secret")
        self._use(fake)
        text = "x\n\npassword: hunter22\nmy pin is 4821\n"
        hi = _mk("a.md", text, text.index("hunter22"), text.index("hunter22") + 8, "password", HIGH,
                 "structural:keyword-assignment")
        pack = _mk("a.md", text, 0, 1, "secret", MEDIUM, "detect-secrets:Hex High Entropy String")
        med = _mk("a.md", text, text.index("4821"), text.index("4821") + 4, "password", MEDIUM, "structural:prose-password")
        kept, dismissed, _ = model.run_layer({"a.md": text}, [hi, pack, med], self.cfg, log=lambda m: None)
        self.assertIn(hi, kept)
        self.assertIn(pack, kept)
        self.assertEqual(dismissed, [med])

    def test_judge_sees_shape_not_value_when_masked(self):
        self.cfg["model"]["judge_masked"] = True
        fake = FakeLLM("secret")
        self._use(fake)
        text = "x\n\nmy pin is Tulip-Harbor-93\n"
        s = text.index("Tulip")
        f = _mk("a.md", text, s, s + 15, "password", MEDIUM, "structural:prose-password")
        model.run_layer({"a.md": text}, [f], self.cfg, log=lambda m: None)
        self.assertTrue(fake.seen)
        self.assertNotIn("Tulip-Harbor-93", fake.seen[0])
        self.assertIn("shape=Aaaa…-Aaaa…-99", fake.seen[0])

    def test_sweep_ignores_values_not_in_text(self):
        self._use(FakeLLM("secret", [{"value": "invented-secret", "kind": "password"},
                                     {"value": "Bluefin1997", "kind": "password"}]))
        text = "x\n\nthe wifi at mom's place is Bluefin1997 btw\n"
        kept, _, st = model.run_layer({"a.md": text}, [], self.cfg, log=lambda m: None)
        self.assertEqual([text[f.start:f.end] for f in kept], ["Bluefin1997"])

    def test_dismissed_values_do_not_block_release(self):
        self._use(FakeLLM("not_secret"))
        n = _note(900, "Bread", "Bread\n\nThe secret to good bread is time.\n")
        res = pipeline.run(self.cfg, "export-clean", notes=[n], flags=_flags([n]), model_layer=True)
        self.assertEqual(res.status, "released", res.message)
        self.assertEqual(res.counts["dismissed"], 1)
        self.assertIn("is time.", (res.release_dir / "notes").rglob("*.md").__next__().read_text())

    def test_sweep_finding_is_redacted_on_release(self):
        self._use(FakeLLM("secret", [{"value": "Bluefin1997", "kind": "password"}]))
        n = _note(901, "Mom", "Mom\n\nthe wifi at mom's place is Bluefin1997 btw\n")
        res = pipeline.run(self.cfg, "export-clean", notes=[n], flags=_flags([n]), model_layer=True)
        self.assertEqual(res.status, "released", res.message)
        out = "".join(p.read_text() for p in (res.release_dir / "notes").rglob("*.md"))
        self.assertNotIn("Bluefin1997", out)


    def test_short_value_in_title_redacted_but_not_inside_longer_numbers(self):
        self._use(FakeLLM("secret", [{"value": "482", "kind": "pin"}]))
        n = _note(903, "Gate 482", "Gate 482\n\ngate code 482 then # ; order 14823 ok\n")
        res = pipeline.run(self.cfg, "export-clean", notes=[n], flags=_flags([n]), model_layer=True)
        self.assertEqual(res.status, "released", res.message)
        out = "".join(p.read_text() for p in (res.release_dir / "notes").rglob("*.md"))
        self.assertNotIn("482 ", out.replace("14823", ""))   # gone from title and body
        self.assertIn("14823", out)                          # longer number untouched

    def test_repeated_value_redacted_everywhere(self):
        self._use(FakeLLM("secret", [{"value": "Bluefin1997", "kind": "password"}]))
        body = "Mom\n\nthe wifi at mom's place is Bluefin1997 btw\n[Bluefin1997](https://example.com/?k=Bluefin1997)\n"
        n = _note(902, "Mom", body)
        res = pipeline.run(self.cfg, "export-clean", notes=[n], flags=_flags([n]), model_layer=True)
        self.assertEqual(res.status, "released", res.message)
        out = "".join(p.read_text() for p in (res.release_dir / "notes").rglob("*.md"))
        self.assertNotIn("Bluefin1997", out)

    def test_sweep_drops_question_words_keeps_answer(self):
        self._use(FakeLLM("secret", [{"value": "maiden name", "kind": "security answer"},
                                     {"value": "first pet", "kind": "security answer"},
                                     {"value": "Quillfeather", "kind": "security answer"}]))
        text = "x\n\nmom's maiden name and first pet: Quillfeather\n"
        kept, _, _ = model.run_layer({"a.md": text}, [], self.cfg, log=lambda m: None)
        self.assertEqual([text[f.start:f.end] for f in kept], ["Quillfeather"])

    def test_sweep_drops_a_decade_keeps_a_city(self):
        self._use(FakeLLM("secret", [{"value": "the seventies", "kind": "security answer"},
                                     {"value": "Blyxford", "kind": "security answer"}]))
        text = "x\n\nmy parents met in the seventies, over in Blyxford\n"
        kept, _, _ = model.run_layer({"a.md": text}, [], self.cfg, log=lambda m: None)
        self.assertEqual([text[f.start:f.end] for f in kept], ["Blyxford"])

    def test_security_answers_get_their_own_judge_prompt(self):
        seen = []
        llm = self._orig(dict(self.cfg, model={**self.cfg["model"], "adjudicator": "x"}))
        llm._ask = lambda system, user, schema: seen.append(system) or {"verdict": "secret"}
        llm.judge("first pet was Quillfeather", "security_answer")
        llm.judge("pin 4821", "pin_or_code")
        self.assertIs(seen[0], llm.SECQ_JUDGE_SYSTEM)
        self.assertIs(seen[1], llm.JUDGE_SYSTEM)


class GlinerWorkers(unittest.TestCase):
    """NAE-6: the worker pool returns exactly the spans of the single-process scan (real model, synthetic text)."""

    def test_pool_matches_single_process(self):
        try:
            model._gliner_dir()
            import gliner  # noqa: F401
        except (ScannerError, ImportError):
            self.skipTest("GLiNER extra or weights not installed")
        texts = {f"n{i}.md": f"Note {i}\n\nthe wifi at the cabin is Harbor{4100 + i} btw\nmy pin is {7300 + i}\n"
                 f"groceries: eggs, flour, butter\nGym locker number {200 + i}, row C.\n" for i in range(12)}
        cfg = config.load(Path("/nonexistent"))
        got = {}
        for w in (1, 2):
            cfg["model"]["gliner_workers"] = w
            fs = model.Gliner(cfg).scan(texts, log=lambda m: None)
            got[w] = sorted((f.file, f.start, f.end, f.kind, f.detector) for f in fs)
        self.assertTrue(got[1])
        self.assertEqual(got[1], got[2])

    def test_auto_worker_count(self):
        self.assertGreaterEqual(model.gliner_workers({"model": {"gliner_workers": 0}}), 1)
        self.assertLessEqual(model.gliner_workers({"model": {"gliner_workers": 0}}), 8)
        self.assertEqual(model.gliner_workers({"model": {"gliner_workers": 3}}), 3)


if __name__ == "__main__":
    unittest.main()
