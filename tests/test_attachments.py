"""Unit tests for read-only attachment inventory (notestore.read_attachments + attachments + cli)."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from notes_audit_export import attachments, cli, config, inventory, notestore


def _create_synthetic_db(db_path: Path) -> tuple[sqlite3.Connection, str]:
    store_uuid = "11111111-2222-3333-4444-555555555555"
    db = sqlite3.connect(db_path)
    db.executescript(
        """
        CREATE TABLE z_metadata (z_uuid TEXT);
        CREATE TABLE z_primarykey (z_ent INTEGER, z_name TEXT);
        CREATE TABLE zicnotedata (z_pk INTEGER PRIMARY KEY, zdata BLOB);
        CREATE TABLE ziccloudsyncingobject (
            z_pk INTEGER PRIMARY KEY,
            z_ent INTEGER,
            zidentifier TEXT,
            ztitle TEXT,
            ztitle1 TEXT,
            ztitle2 TEXT,
            zname TEXT,
            zparent INTEGER,
            zfoldertype INTEGER,
            zfolder INTEGER,
            zaccount2 INTEGER,
            zaccount7 INTEGER,
            zcreationdate1 REAL,
            zcreationdate3 REAL,
            zmodificationdate1 REAL,
            zispasswordprotected INTEGER,
            zcryptotag BLOB,
            zmarkedfordeletion INTEGER,
            zserversharedata BLOB,
            znotedata INTEGER,
            znote INTEGER,
            zmedia INTEGER,
            ztypeuti TEXT,
            zfilesize INTEGER,
            zfilename TEXT,
            zurlstring TEXT,
            zparentattachment INTEGER,
            zgeneration TEXT,
            zgeneration1 TEXT,
            zfallbackpdfgeneration TEXT,
            zfallbackimagegeneration TEXT,
            zneedsinitialfetchfromcloud INTEGER,
            zneedstobefetchedfromcloud INTEGER,
            zmergeabledata1 BLOB,
            zalttext TEXT
        );
        """
    )
    db.execute("INSERT INTO z_metadata VALUES (?)", (store_uuid,))
    for eid, name in [
        (5, "ICAttachment"),
        (9, "ICInlineAttachment"),
        (11, "ICMedia"),
        (12, "ICNote"),
        (14, "ICAccount"),
        (15, "ICFolder"),
    ]:
        db.execute("INSERT INTO z_primarykey VALUES (?, ?)", (eid, name))
    db.execute("INSERT INTO ziccloudsyncingobject (z_pk, z_ent, zname) VALUES (1, 14, 'iCloud')")
    db.execute("INSERT INTO ziccloudsyncingobject (z_pk, z_ent, ztitle2, zfoldertype) VALUES (2, 15, 'Notes', 0)")
    db.commit()
    return db, store_uuid


class AttachmentInventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cfg = config.load(self.tmp / "none.toml")
        self.cfg["paths"].update(quarantine=self.tmp / "q", release=self.tmp / "out", log=self.tmp / "runs.log")
        self.container = self.tmp / "container"
        self.acct_dir = self.container / "Accounts" / "ACCT-1"
        self.acct_dir.mkdir(parents=True)
        self.db_path = self.container / "NoteStore.sqlite"
        self.db, self.store_uuid = _create_synthetic_db(self.db_path)

    def tearDown(self):
        self.db.close()

    def _add_note(self, pk: int, title: str, *, locked: bool = False, deleted: bool = False) -> str:
        nd_pk = 1000 + pk
        self.db.execute("INSERT INTO zicnotedata VALUES (?, ?)", (nd_pk, b"dummy"))
        self.db.execute(
            """INSERT INTO ziccloudsyncingobject
               (z_pk, z_ent, ztitle1, zfolder, zaccount7, zispasswordprotected, zcryptotag, zmarkedfordeletion, znotedata)
               VALUES (?, 12, ?, 2, 1, ?, ?, ?, ?)""",
            (pk, title, int(locked), b"tag" if locked else None, int(deleted), nd_pk),
        )
        return f"x-coredata://{self.store_uuid}/ICNote/p{pk}"

    def _add_media_attachment(
        self,
        apk: int,
        note_pk: int,
        uti: str,
        filename: str | None,
        db_size: int | None,
        *,
        disk_size: int | None = None,
        gen: str = "1_GEN",
        needs_fetch: bool = False,
        icloud_placeholder: bool = False,
    ):
        mpk = 5000 + apk
        mident = f"M-{apk}"
        self.db.execute(
            """INSERT INTO ziccloudsyncingobject
               (z_pk, z_ent, zidentifier, zfilename, zgeneration1, zneedsinitialfetchfromcloud)
               VALUES (?, 11, ?, ?, ?, ?)""",
            (mpk, mident, filename, gen, int(needs_fetch)),
        )
        self.db.execute(
            """INSERT INTO ziccloudsyncingobject
               (z_pk, z_ent, zidentifier, znote, zmedia, ztypeuti, zfilesize, zneedsinitialfetchfromcloud)
               VALUES (?, 5, ?, ?, ?, ?, ?, ?)""",
            (apk, f"A-{apk}", note_pk, mpk, uti, db_size, int(needs_fetch)),
        )
        if disk_size is not None and filename is not None:
            p = self.acct_dir / "Media" / mident / gen / filename
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"\x00" * disk_size)
            # Make file unreadable (0o000) to prove inventory never opens attachment files.
            p.chmod(0o000)
        elif icloud_placeholder and filename is not None:
            p = self.acct_dir / "Media" / mident / gen / f".{filename}.icloud"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"placeholder")

    def test_inventory_aggregates_top20_icloud_and_excludes_locked(self):
        nid_a = self._add_note(10, "Project Alpha")
        nid_b = self._add_note(11, "Voice Memos")
        self._add_note(12, "Plain Note")
        nid_locked = self._add_note(13, "Top Secret Locked", locked=True)

        # 22 eligible PNG files of increasing sizes to verify top-20 cap & sorting
        for i in range(1, 23):
            self._add_media_attachment(
                100 + i, 10, "public.png", f"img_{i:02d}.png", i * 1000, disk_size=i * 1000
            )

        # DB zfilesize=0 fallback to disk size (like Call Recording.m4a)
        self._add_media_attachment(200, 11, "com.apple.m4a-audio", "Call Recording.m4a", 0, disk_size=50000)

        # Scanned Paper PDF via FallbackPDFs
        self.db.execute(
            """INSERT INTO ziccloudsyncingobject
               (z_pk, z_ent, zidentifier, znote, ztypeuti, zfilesize, zfallbackpdfgeneration)
               VALUES (201, 5, 'SCAN-1', 11, 'com.apple.paper.doc.scan', 0, '1_PDFGEN')"""
        )
        fb_pdf = self.acct_dir / "FallbackPDFs" / "SCAN-1" / "1_PDFGEN" / "FallbackPDF.pdf"
        fb_pdf.parent.mkdir(parents=True, exist_ok=True)
        fb_pdf.write_bytes(b"%" * 40000)
        fb_pdf.chmod(0o000)

        # Inline non-file attachments (URL + table) on Plain Note
        self.db.execute(
            "INSERT INTO ziccloudsyncingobject (z_pk, z_ent, zidentifier, znote, ztypeuti, zfilesize) VALUES (202, 5, 'U-1', 12, 'public.url', 0)"
        )
        self.db.execute(
            "INSERT INTO ziccloudsyncingobject (z_pk, z_ent, zidentifier, znote, ztypeuti, zfilesize) VALUES (203, 5, 'T-1', 12, 'com.apple.notes.table', 0)"
        )

        # iCloud-not-downloaded variants on eligible note 11:
        # 1) DB fetch flag set with DB size
        self._add_media_attachment(204, 11, "com.adobe.pdf", "cloud_flagged.pdf", 12345, disk_size=None, needs_fetch=True)
        # 2) .icloud placeholder with unknown DB size (0)
        self._add_media_attachment(205, 11, "public.jpeg", "evicted.jpg", 0, disk_size=None, icloud_placeholder=True)
        # 3) Missing on disk with DB size
        self._add_media_attachment(206, 11, "public.heic", "missing_local.heic", 9000, disk_size=None)

        # Huge attachment on LOCKED note — must NEVER leak title or filename into eligible/largest_20
        self._add_media_attachment(300, 13, "com.adobe.pdf", "secret_tax_return.pdf", 9999999, disk_size=9999999)
        self.db.commit()

        notes = notestore.read_notes(self.db_path, with_bodies=False)
        atts = notestore.read_attachments(self.db_path, notes_container=self.container)
        flags = {
            n.note_id: {"locked": n.password_protected, "shared": n.shared, "folder": "Notes"}
            for n in notes
        }
        decisions = inventory.decide(notes, flags, self.cfg)
        inv = attachments.build_inventory(decisions, atts)

        # the local file, for the text reader; none for what is only in iCloud
        path = {a.pk: a.path for a in atts}
        self.assertEqual(path[201], fb_pdf)
        self.assertEqual(path[200].name, "Call Recording.m4a")
        self.assertEqual([path[k] for k in (202, 203, 204, 205, 206)], [None] * 5)

        # Notes cross-check
        self.assertEqual(inv["notes_crosscheck"]["total_in_store"], 4)
        self.assertEqual(inv["notes_crosscheck"]["eligible"], 3)
        self.assertEqual(inv["notes_crosscheck"]["excluded"], 1)

        ef = inv["eligible_notes"]["file_attachments"]
        # 22 png + 1 m4a + 1 scan pdf + 3 icloud = 27 file attachments across 2 notes (10 and 11)
        self.assertEqual(ef["total_count"], 27)
        self.assertEqual(ef["notes_with_attachments"], 2)
        expected_bytes = sum(i * 1000 for i in range(1, 23)) + 50000 + 40000 + 12345 + 0 + 9000
        self.assertEqual(ef["total_bytes"], expected_bytes)

        # Breakdown by extension & type
        self.assertEqual(ef["by_extension"][".png"], {"count": 22, "bytes": sum(i * 1000 for i in range(1, 23))})
        self.assertEqual(ef["by_extension"][".m4a"], {"count": 1, "bytes": 50000})
        self.assertEqual(ef["by_extension"][".pdf"], {"count": 2, "bytes": 52345})
        self.assertEqual(ef["by_type"]["com.apple.paper.doc.scan"], {"count": 1, "bytes": 40000})

        # Top 20 largest
        self.assertEqual(len(ef["largest_20"]), 20)
        self.assertEqual(ef["largest_20"][0]["filename"], "Call Recording.m4a")
        self.assertEqual(ef["largest_20"][0]["note_id"], nid_b)
        self.assertEqual(ef["largest_20"][0]["bytes"], 50000)
        self.assertEqual(ef["largest_20"][1]["filename"], "FallbackPDF.pdf")
        self.assertEqual(ef["largest_20"][2]["note_id"], nid_a)
        self.assertEqual(ef["largest_20"][2]["bytes"], 22000)

        # iCloud not downloaded
        ic = ef["icloud_not_downloaded"]
        self.assertEqual(ic["count"], 3)
        self.assertEqual(ic["db_recorded_bytes"], 12345 + 9000)
        self.assertEqual(ic["size_unknown_count"], 1)

        # Inline attachments
        self.assertEqual(inv["eligible_notes"]["inline_attachments"]["total_count"], 2)
        self.assertEqual(inv["eligible_notes"]["all_icattachments"]["notes_with_any_attachment"], 3)

        # Locked note privacy: never leak locked title or filename anywhere in JSON
        serialized = json.dumps(inv)
        self.assertNotIn("Top Secret Locked", serialized)
        self.assertNotIn("secret_tax_return.pdf", serialized)
        self.assertEqual(inv["excluded_notes"]["file_attachments_count"], 1)
        self.assertEqual(inv["excluded_notes"]["file_attachments_bytes"], 9999999)

    def test_cli_writes_outbox_json_and_prints_summary(self):
        self._add_note(10, "Note One")
        self._add_media_attachment(100, 10, "public.png", "pic.png", 1234, disk_size=1234)
        self.db.commit()

        notes = notestore.read_notes(self.db_path, with_bodies=False)
        atts = notestore.read_attachments(self.db_path, notes_container=self.container)
        flags = {n.note_id: {"locked": False, "shared": False, "folder": "Notes"} for n in notes}
        out_file = self.tmp / "outbox" / "attachment-inventory-2026-12-12.json"

        orig_run_inv = attachments.run_inventory

        def fake_run(cfg, **kw):
            return orig_run_inv(cfg, notes=notes, flags=flags, attachments=atts, **kw)

        cfg_path = self.tmp / "cfg.toml"
        cfg_path.write_text(
            f'[paths]\nquarantine = "{self.cfg["paths"]["quarantine"]}"\n'
            f'release = "{self.cfg["paths"]["release"]}"\n'
            f'log = "{self.cfg["paths"]["log"]}"\n'
        )
        with mock.patch.object(attachments, "run_inventory", side_effect=fake_run):
            rc = cli.main(["--config", str(cfg_path), "attachments", "--out", str(out_file)])
        self.assertEqual(rc, 0)
        self.assertTrue(out_file.exists())
        loaded = json.loads(out_file.read_text())
        self.assertEqual(loaded["eligible_notes"]["file_attachments"]["total_count"], 1)
        self.assertEqual(loaded["eligible_notes"]["file_attachments"]["total_bytes"], 1234)

        no_write_file = self.tmp / "outbox" / "should-not-exist.json"
        with mock.patch.object(attachments, "run_inventory", side_effect=fake_run):
            rc2 = cli.main(["--config", str(cfg_path), "--json", "attachment-inventory", "--out", str(no_write_file), "--no-write"])
        self.assertEqual(rc2, 0)
        self.assertFalse(no_write_file.exists())


if __name__ == "__main__":
    unittest.main()
