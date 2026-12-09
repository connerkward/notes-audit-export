"""Read-only access to Apple Notes' NoteStore.sqlite and protobuf -> Markdown.

The protobuf parser and schemas are vendored from dunhamsteve/notesutils
(public domain, https://github.com/dunhamsteve/notesutils, commit 582e569).
The Markdown renderer is new.

The database is opened with SQLite's read-only URI mode on a private snapshot
copy, so this module can never write to the live Notes store.
"""
from __future__ import annotations

import re
import shutil
import sqlite3
import struct
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

NOTES_CONTAINER = Path.home() / "Library/Group Containers/group.com.apple.notes"
NOTESTORE = NOTES_CONTAINER / "NoteStore.sqlite"
CORE_DATA_EPOCH = datetime(2001, 1, 1, tzinfo=timezone.utc)
OBJ = "\ufffc"  # attachment placeholder character in the note string

# ---------------------------------------------------------------- protobuf (vendored)

def _uvarint(data, pos):
    x = s = 0
    while True:
        b = data[pos]
        pos += 1
        x |= (b & 0x7F) << s
        if b < 0x80:
            return x, pos
        s += 7


def _readbytes(data, pos):
    n, pos = _uvarint(data, pos)
    return data[pos:pos + n], pos + n


def _readstruct(fmt, n):
    return lambda data, pos: (struct.unpack_from(fmt, data, pos)[0], pos + n)


_READERS = [_uvarint, _readstruct("<d", 8), _readbytes, None, None, _readstruct("<f", 4)]


def parse(data, schema):
    obj = {}
    pos = 0
    while pos < len(data):
        val, pos = _uvarint(data, pos)
        typ, key = val & 7, val >> 3
        val, pos = _READERS[typ](data, pos)
        if key not in schema:
            continue
        name, repeated, typ = schema[key]
        if isinstance(typ, dict):
            val = parse(val, typ)
        if typ == "string":
            val = val.decode("utf8")
        if repeated:
            val = obj.get(name, []) + [val]
        obj[name] = val
    return obj


S_STRING = {
    2: ["string", 0, "string"],
    5: ["attributeRun", 1, {
        1: ["length", 0, 0],
        2: ["paragraphStyle", 0, {
            1: ["style", 0, 0],
            4: ["indent", 0, 0],
            5: ["todo", 0, {1: ["todoUUID", 0, "bytes"], 2: ["done", 0, 0]}],
        }],
        5: ["fontHints", 0, 0],
        6: ["underline", 0, 0],
        7: ["strikethrough", 0, 0],
        9: ["link", 0, "string"],
        12: ["attachmentInfo", 0, {1: ["attachmentIdentifier", 0, "string"], 2: ["typeUTI", 0, "string"]}],
    }],
}
S_DOC = {2: ["version", 1, {3: ["data", 0, S_STRING]}]}
_S_OID = {2: ["unsignedIntegerValue", 0, 0], 4: ["stringValue", 0, "string"], 6: ["objectIndex", 0, 0]}
_S_DICT = {1: ["element", 1, {1: ["key", 0, _S_OID], 2: ["value", 0, _S_OID]}]}
S_TABLE = {2: ["version", 1, {3: ["data", 0, {
    3: ["object", 1, {
        1: ["registerLatest", 0, {2: ["contents", 0, _S_OID]}],
        6: ["dictionary", 0, _S_DICT],
        10: ["string", 0, S_STRING],
        13: ["custom", 0, {1: ["type", 0, 0], 3: ["mapEntry", 1, {1: ["key", 0, 0], 2: ["value", 0, _S_OID]}]}],
        16: ["orderedSet", 0, {
            1: ["ordering", 0, {
                1: ["array", 0, {1: ["contents", 0, S_STRING], 2: ["attachments", 1, {1: ["index", 0, 0], 2: ["uuid", 0, 0]}]}],
                2: ["contents", 0, _S_DICT],
            }],
            2: ["elements", 0, _S_DICT],
        }],
    }],
    4: ["keyItem", 1, "string"],
    5: ["typeItem", 1, "string"],
    6: ["uuidItem", 1, "bytes"],
}]}]}


def _process_archive(table):
    def dodict(v):
        return {coerce(e["key"]): coerce(e["value"]) for e in v.get("element", [])}

    def coerce(o):
        [(k, v)] = o.items()
        if k == "custom":
            rval = {table["keyItem"][e["key"]]: coerce(e["value"]) for e in v["mapEntry"]}
            typ = table["typeItem"][v["type"]]
            if typ == "com.apple.CRDT.NSUUID":
                return table["uuidItem"][rval["UUIDIndex"]]
            if typ == "com.apple.CRDT.NSString":
                return rval["self"]
            return rval
        if k == "objectIndex":
            return coerce(table["object"][v])
        if k == "registerLatest":
            return coerce(v["contents"])
        if k == "orderedSet":
            elements = dodict(v["elements"])
            contents = dodict(v["ordering"]["contents"])
            out = []
            for a in v["ordering"]["array"]["attachments"]:
                value = contents[a["uuid"]]
                if value not in out and a["uuid"] in elements:
                    out.append(value)
            return out
        if k == "dictionary":
            return dodict(v)
        if k in ("stringValue", "unsignedIntegerValue", "string"):
            return v
        raise ValueError(f"unhandled CRDT type {k}")

    return coerce(table["object"][0])

# ---------------------------------------------------------------- Markdown rendering

_HEADINGS = {0: "# ", 1: "## ", 2: "### "}


def _inline(frag: str, run: dict) -> str:
    if not frag.strip():
        return frag
    lead = frag[: len(frag) - len(frag.lstrip())]
    trail = frag[len(frag.rstrip()):]
    core = frag.strip()
    hints = run.get("fontHints", 0)
    if hints & 1:
        core = f"**{core}**"
    if hints & 2:
        core = f"*{core}*"
    if run.get("strikethrough"):
        core = f"~~{core}~~"
    if run.get("link"):
        core = f"[{core}]({run['link']})"
    return lead + core + trail


def render_markdown(doc: dict | None, attachments: dict[str, str]) -> str:
    """Render a decoded note attributed string as Markdown.

    `attachments` maps attachment identifier -> Markdown replacement text.
    """
    if not doc:
        return ""
    text = doc.get("string", "")
    lines: list[str] = []
    cur: list[str] = []
    cur_style: dict = {}
    in_code = False
    pos = 0

    def flush():
        nonlocal in_code
        body = "".join(cur)
        style = cur_style.get("style", -1)
        indent = "  " * cur_style.get("indent", 0)
        if style == 4:
            if not in_code:
                lines.append("```")
                in_code = True
            lines.append(body)
            return
        if in_code:
            lines.append("```")
            in_code = False
        if style not in (100, 101, 102, 103) and lines and lines[-1] != "":
            lines.append("")  # each Notes paragraph is its own Markdown paragraph
        if style in _HEADINGS and body.strip():
            lines.append(_HEADINGS[style] + body.strip())
        elif not body.strip():
            pass  # empty paragraph: the separator above already covers it
        elif style == 100:
            lines.append(f"{indent}- {body}")
        elif style == 101:
            lines.append(f"{indent}* {body}")
        elif style == 102:
            lines.append(f"{indent}1. {body}")
        elif style == 103:
            done = cur_style.get("todo", {}).get("done")
            lines.append(f"{indent}- [{'x' if done else ' '}] {body}")
        else:
            lines.append(body)

    for run in doc.get("attributeRun", []):
        n = run["length"]
        for frag in re.findall(r"\n|[^\n]+", text[pos:pos + n]):
            if frag == "\n":
                flush()
                cur, cur_style = [], {}
                continue
            if not cur:
                cur_style = run.get("paragraphStyle", {})
            info = run.get("attachmentInfo")
            if info and OBJ in frag:
                rep = attachments.get(info.get("attachmentIdentifier"),
                                      f"[attachment: {info.get('typeUTI', 'unknown')}]")
                frag = frag.replace(OBJ, rep)
                cur.append(frag)
            else:
                cur.append(_inline(frag, run))
        pos += n
    if cur:
        flush()
    if in_code:
        lines.append("```")
    return "\n".join(lines).rstrip() + "\n"


def _md_cell(s: str) -> str:
    return s.strip().replace("|", "\\|").replace("\n", "<br>")


def render_table_markdown(table_pb: dict) -> str:
    t = _process_archive(table_pb)
    rows = []
    for row in t["crRows"]:
        rows.append([
            _md_cell(render_markdown(t.get("cellColumns", {}).get(col, {}).get(row), {}))
            for col in t["crColumns"]
        ])
    if not rows:
        return ""
    width = max(len(r) for r in rows)
    out = ["| " + " | ".join(rows[0]) + " |", "|" + "---|" * width]
    out += ["| " + " | ".join(r) + " |" for r in rows[1:]]
    return "\n" + "\n".join(out) + "\n"

# ---------------------------------------------------------------- database access


@dataclass
class StoreNote:
    pk: int
    note_id: str           # x-coredata://<store>/ICNote/p<pk>, same form the bridge returns
    title: str
    folder_path: str       # "Parent/Child"
    account: str
    created: str | None
    modified: str | None
    password_protected: bool
    encrypted: bool
    in_trash: bool
    marked_for_deletion: bool
    shared: bool           # note or any ancestor folder carries share data
    has_data: bool
    attachment_count: int = 0
    markdown: str | None = field(default=None, repr=False)


def snapshot(dest_dir: Path, source: Path = NOTESTORE) -> Path:
    """Copy NoteStore.sqlite (+ WAL/SHM so un-checkpointed edits are included)."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        for suffix in ("", "-wal", "-shm"):
            src = Path(str(source) + suffix)
            if src.exists():
                shutil.copy2(src, dest_dir / (source.name + suffix))
    except PermissionError as e:
        raise StoreAccessError(
            f"macOS denied read access to {source} ({e.strerror}). The process that launched this "
            "tool needs Full Disk Access (System Settings > Privacy & Security > Full Disk Access). "
            "Terminal usually has it; a launchd job's interpreter usually does not.") from None
    return dest_dir / source.name


class StoreAccessError(RuntimeError):
    pass


def _connect(db_path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)


def _date(v) -> str | None:
    if v is None:
        return None
    return (CORE_DATA_EPOCH + timedelta(seconds=float(v))).isoformat()


def read_notes(db_path: Path, with_bodies: bool) -> list[StoreNote]:
    db = _connect(db_path)
    try:
        store_uuid = db.execute("select z_uuid from z_metadata").fetchone()[0]
        ent = dict(db.execute("select z_name, z_ent from z_primarykey"))
        folders = {
            pk: (title or "", parent, ftype, share is not None)
            for pk, title, parent, ftype, share in db.execute(
                "select z_pk, ztitle2, zparent, zfoldertype, zserversharedata "
                "from ziccloudsyncingobject where z_ent = ?", (ent["ICFolder"],))
        }
        accounts = dict(db.execute(
            "select z_pk, zname from ziccloudsyncingobject where z_ent = ?", (ent["ICAccount"],)))

        def folder_chain(fpk):
            names, shared, trash, seen = [], False, False, set()
            while fpk in folders and fpk not in seen:
                seen.add(fpk)
                title, parent, ftype, share = folders[fpk]
                names.append(title)
                shared |= share
                trash |= ftype == 1
                fpk = parent
            return "/".join(reversed(names)), shared, trash

        att_counts = dict(db.execute(
            "select znote, count(*) from ziccloudsyncingobject where z_ent = ? and znote is not null group by znote",
            (ent["ICAttachment"],)))

        rows = db.execute(
            """select n.z_pk, n.ztitle1, n.zfolder, coalesce(n.zaccount7, n.zaccount2),
                      coalesce(n.zcreationdate3, n.zcreationdate1), n.zmodificationdate1,
                      coalesce(n.zispasswordprotected, 0), n.zcryptotag is not null,
                      coalesce(n.zmarkedfordeletion, 0), n.zserversharedata is not null,
                      nd.zdata
               from ziccloudsyncingobject n
               left join zicnotedata nd on n.znotedata = nd.z_pk
               where n.z_ent = ?""", (ent["ICNote"],)).fetchall()

        attachments = _attachment_markdown(db, ent) if with_bodies else {}

        notes = []
        for pk, title, fpk, apk, cdate, mdate, pw, enc, mdel, nshare, data in rows:
            fpath, fshared, ftrash = folder_chain(fpk)
            note = StoreNote(
                pk=pk, note_id=f"x-coredata://{store_uuid}/ICNote/p{pk}", title=title or "",
                folder_path=fpath, account=accounts.get(apk, "") or "",
                created=_date(cdate), modified=_date(mdate),
                password_protected=bool(pw), encrypted=bool(enc), in_trash=ftrash,
                marked_for_deletion=bool(mdel), shared=bool(nshare) or fshared,
                has_data=data is not None, attachment_count=att_counts.get(pk, 0),
            )
            # Bodies are only ever decoded for notes that are neither locked nor encrypted.
            if with_bodies and data is not None and not note.password_protected and not note.encrypted:
                doc = parse(zlib.decompress(data, 47), S_DOC)["version"][0]["data"]
                note.markdown = render_markdown(doc, attachments)
            notes.append(note)
        return notes
    finally:
        db.close()


def _attachment_markdown(db: sqlite3.Connection, ent: dict) -> dict[str, str]:
    out = {}
    q = """select a.zidentifier, a.zmergeabledata1, a.ztypeuti, b.zfilename, a.zurlstring, a.ztitle
           from ziccloudsyncingobject a left join ziccloudsyncingobject b on a.zmedia = b.z_pk
           where a.z_ent = ? and a.zcryptotag is null and a.ztypeuti is not null"""
    for ident, data, uti, fname, url, title in db.execute(q, (ent["ICAttachment"],)):
        try:
            if uti == "com.apple.notes.table" and data:
                out[ident] = render_table_markdown(parse(zlib.decompress(data, 47), S_TABLE)["version"][0]["data"])
            elif uti == "public.url" and url:
                out[ident] = f"[{title or url}]({url})"
            else:
                out[ident] = f"[attachment: {fname or title or uti}]"
        except Exception as e:  # a single undecodable attachment must not abort the run
            out[ident] = f"[attachment: {uti} (undecodable: {type(e).__name__})]"
    # Inline attachments (hashtags, mentions, inline links) render as their alt text
    for ident, alt in db.execute(
            "select zidentifier, zalttext from ziccloudsyncingobject where z_ent = ?",
            (ent.get("ICInlineAttachment", -1),)):
        out.setdefault(ident, alt or "")
    return out
