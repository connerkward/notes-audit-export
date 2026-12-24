"""Text and QR codes read from attachments (NAE-1): real readers on images drawn here, fresh synthetic secrets per run.

Reader tests are skipped where the reader, Pillow or qrencode is missing; the encrypted-release tests need age."""
from __future__ import annotations

import io
import json
import shutil
import string
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from notes_audit_export import config, extract, notestore, pipeline
from notes_audit_export.scan.structural import ATTACHMENT_HEADING, scan_text
from tests.test_acceptance import _all_text, _flags, _note, _rand

try:
    from PIL import Image, ImageDraw, ImageFont
    READER = extract.backend()
except (ImportError, extract.ExtractError):
    READER = None


def picture(path: Path, *lines: str) -> Path:
    im = Image.new("RGB", (1500, 120 + 110 * len(lines)), "white")
    for i, s in enumerate(lines):
        ImageDraw.Draw(im).text((60, 50 + 110 * i), s, fill="black", font=ImageFont.load_default(56))
    im.save(path)
    return path


def att(pk, note_pk, path, **kw):
    d = dict(pk=pk, note_pk=note_pk, note_id=None, identifier=str(pk), type_uti="public.data", filename=Path(path).name if path else "x.png",
             extension="", is_file=True, bytes=1, db_bytes=1, disk_bytes=1, size_source="disk", icloud_not_downloaded=False,
             icloud_reason=None, encrypted=False, marked_for_deletion=False, path=path)
    return notestore.StoreAttachment(**{**d, **kw})


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = config.load(self.tmp / "none.toml")
        self.cfg["paths"].update(quarantine=self.tmp / "q", release=self.tmp / "out", log=self.tmp / "runs.log")
        self.cfg["model"]["enabled"] = False

    def run_(self, notes, atts=(), mode="export-clean", **kw):
        return pipeline.run(self.cfg, mode, notes=notes, flags=_flags(notes), attachments=list(atts), **kw)


class Rows(unittest.TestCase):
    def test_columns_join_and_lines_stay_apart(self):
        self.assertEqual(extract.rows([("hunter", .6, .101, .02), ("Password", .1, .1, .02), ("Email", .1, .05, .02)]),
                         "Email\nPassword hunter")

    def test_label_above_value_only_in_attachment_text(self):
        def hits(t): return [t[s:e] for s, e, *_, rule in scan_text(t, {}) if rule == "label-above-value"]
        body = "Network\nHarbor\nPassword\nBluefinRiver\n"
        self.assertEqual(hits(body), [])
        self.assertEqual(hits(f"x\n\n{ATTACHMENT_HEADING}\n\n### a.png\n\n{body}"), ["BluefinRiver"])
        self.assertEqual(hits(f"x\n\n{ATTACHMENT_HEADING}\n\n### a.png\n\nPassword\nrequired\n"), [])


@unittest.skipUnless(READER, "no reader or no Pillow here")
class Reading(Base):
    def setUp(self):
        super().setUp()
        self.cfg["attachments"]["text"] = True

    def test_plain_text_is_exported_with_its_note(self):
        n = _note(1, "Trip", "Trip\n\n[attachment: sign.png]\n")
        res = self.run_([n], [att(10, 1, picture(self.tmp / "sign.png", "Lantern festival", "opens at noon"))])
        self.assertEqual(res.status, "released", res.message)
        out = _all_text(res.release_dir)
        self.assertIn("Lantern festival", out); self.assertIn("### sign.png", out)
        self.assertEqual(res.counts["attachments"]["with_text"], 1)
        self.assertIn("read from 1 images", json.loads((res.release_dir / "manifest.json").read_text())["notice"])

    def test_a_finding_withholds_all_text_of_that_attachment_only(self):
        pw = _rand(string.ascii_uppercase, 4) + _rand("23456789", 5)
        n = _note(1, "Cabin", "Cabin\n\nBring wood.\n")
        res = self.run_([n], [att(10, 1, picture(self.tmp / "router.png", "Harbor router", "wifi password is " + pw)),
                              att(11, 1, picture(self.tmp / "map.png", "Follow the river trail"))])
        self.assertEqual(res.status, "released", res.message)
        out = _all_text(res.release_dir)
        self.assertNotIn(pw, out); self.assertNotIn("Harbor router", out)
        self.assertIn("river trail", out); self.assertIn("Bring wood.", out)
        self.assertEqual(res.counts["attachments"]["withheld"], 1)

    def test_scanned_pdf_without_a_text_layer(self):
        picture(self.tmp / "p.png", "Boat licence renewal", "door code: 482913")
        Image.open(self.tmp / "p.png").save(self.tmp / "scan.pdf", resolution=150)
        got = extract.read(self.tmp / "scan.pdf", READER)
        self.assertIn("Boat licence", got); self.assertIn("482913", got)
        res = self.run_([_note(1, "Scan", "Scan\n")], [att(10, 1, self.tmp / "scan.pdf")])
        self.assertNotIn("482913", _all_text(res.release_dir))

    @unittest.skipUnless(shutil.which("qrencode"), "no qrencode")
    def test_two_factor_qr_code_holds_the_note(self):
        seed = _rand("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 32)
        subprocess.run(["qrencode", "-s", "8", "-o", self.tmp / "qr.png", f"otpauth://totp/Example:alice?secret={seed}"], check=True)
        n = _note(1, "Setup", "Setup\n\nscan this\n")
        res = self.run_([n], [att(10, 1, self.tmp / "qr.png")])
        self.assertEqual((res.counts["held"], res.counts["release"]), (1, 0))
        res = self.run_([n], [att(10, 1, self.tmp / "qr.png")], resolve_high="redact", run_id="second")
        self.assertEqual(res.status, "released", res.message)
        self.assertNotIn(seed, _all_text(res.release_dir))

    def test_what_must_not_be_opened(self):
        p = picture(self.tmp / "a.png", "Lantern")
        got, n = extract.for_notes([att(1, 1, p, encrypted=True), att(2, 1, p, icloud_not_downloaded=True), att(3, 1, None),
                                    att(4, 99, p), att(5, 1, p, marked_for_deletion=True)], {1})
        self.assertEqual(got, {}); self.assertEqual((n["locked"], n["not_on_this_mac"], n["with_text"]), (1, 2, 0))

    def test_pages_of_a_scan_belong_to_the_note_of_their_parent(self):
        got, _ = extract.for_notes([att(1, 7, None, is_file=False), att(2, None, picture(self.tmp / "a.png", "Lantern"), parent_pk=1)], {7})
        self.assertIn("Lantern", got[7][0][1])

    def test_broken_and_other_files_do_not_stop_the_run(self):
        (self.tmp / "bad.png").write_bytes(b"\x89PNG broken"); (self.tmp / "a.zip").write_bytes(b"PK\3\4")
        _, n = extract.for_notes([att(1, 1, self.tmp / "bad.png"), att(2, 1, self.tmp / "a.zip")], {1})
        self.assertEqual((n["failed"], n["other_type"]), (1, 1))


class Default(Base):
    def test_off_unless_asked(self):
        self.assertFalse(self.cfg["attachments"]["text"])
        res = self.run_([_note(1, "Trip", "Trip\n\n[attachment: a.png]\n")], [att(1, 1, self.tmp / "a.png")])
        self.assertEqual(res.notice, pipeline.ATTACHMENT_NOTICE)
        self.assertNotIn(ATTACHMENT_HEADING, _all_text(res.release_dir))


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "no age")
class Encrypted(Base):
    def test_only_the_encrypted_archive_is_released(self):
        key = subprocess.run(["age-keygen"], capture_output=True, text=True, check=True).stdout
        (self.tmp / "key").write_text(key)
        self.cfg["output"]["encrypt_to"] = key.split("public key: ")[1].split()[0]
        res = self.run_([_note(1, "Trip", "Trip\n\nLantern festival\n")])
        self.assertEqual(res.status, "released", res.message)
        self.assertEqual([p.name for p in (self.tmp / "out").iterdir()], [f"{res.run_id}.tar.age"])
        self.assertFalse((res.quarantine_dir / "candidate").exists())
        tar = subprocess.run(["age", "-d", "-i", self.tmp / "key", res.release_dir], capture_output=True, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as t:
            md = next(m for m in t.getmembers() if m.name.endswith(".md") and "/notes/" in m.name)
            self.assertIn(b"Lantern festival", t.extractfile(md).read())

    def test_a_bad_key_releases_nothing(self):
        self.cfg["output"]["encrypt_to"] = "age1nonsense"
        with self.assertRaises(extract.ExtractError):
            self.run_([_note(1, "Trip", "Trip\n\nLantern festival\n")])
        self.assertEqual(list((self.tmp / "out").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
