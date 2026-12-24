"""Read-only attachment inventory across Apple Notes (aggregate metadata only)."""
from __future__ import annotations

import json
import os
import shutil
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import inventory, notestore
from .pipeline import _log, _private_dir, new_run_id

DEFAULT_OUTBOX_DIR = Path.home() / ".rich-notes-bridge" / "outbox"


def default_outbox_path(outbox_dir: Path | None = None, date_str: str | None = None) -> Path:
    d = (outbox_dir or DEFAULT_OUTBOX_DIR).expanduser()
    day = date_str or datetime.now().strftime("%Y-%m-%d")
    return d / f"attachment-inventory-{day}.json"


def _human_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(val) < 1024.0 or unit == "TB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{n} B"


def _aggregate_groups(items: list[notestore.StoreAttachment], key_fn) -> dict[str, dict[str, int]]:
    buckets: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for a in items:
        k = key_fn(a)
        buckets[k][0] += 1
        buckets[k][1] += a.bytes
    return {
        k: {"count": v[0], "bytes": v[1]}
        for k, v in sorted(buckets.items(), key=lambda kv: (-kv[1][1], -kv[1][0], kv[0]))
    }


def _icloud_summary(items: list[notestore.StoreAttachment], notes_by_pk: dict[int, notestore.StoreNote] | None) -> dict:
    nd = [a for a in items if a.icloud_not_downloaded]
    out: dict = {
        "count": len(nd),
        "db_recorded_bytes": sum(a.db_bytes for a in nd if a.db_bytes is not None),
        "size_unknown_count": sum(1 for a in nd if a.db_bytes is None),
    }
    if notes_by_pk is not None:
        out["items"] = [
            {
                "note_title": notes_by_pk[a.note_pk].title if a.note_pk in notes_by_pk else "",
                "note_id": a.note_id,
                "filename": a.filename,
                "type": a.type_uti,
                "extension": a.extension,
                "db_bytes": a.db_bytes,
                "reason": a.icloud_reason,
            }
            for a in sorted(nd, key=lambda x: (-(x.db_bytes or 0), x.pk))
        ]
    return out


def build_inventory(
    decisions: list[inventory.Decision],
    attachments: list[notestore.StoreAttachment],
    *,
    generated_at: datetime | None = None,
) -> dict:
    """Aggregate attachment metadata without exposing bodies or excluded-note titles/filenames."""
    now = generated_at or datetime.now(timezone.utc)
    eligible_by_pk = {d.note.pk: d.note for d in decisions if d.eligible}
    excluded_pks = {d.note.pk for d in decisions if not d.eligible}
    reasons = Counter(reason for d in decisions for reason in d.reasons)

    active = [a for a in attachments if not a.marked_for_deletion]
    deleted_count = len(attachments) - len(active)

    elig_all = [a for a in active if a.note_pk in eligible_by_pk]
    elig_files = [a for a in elig_all if a.is_file]
    elig_inline = [a for a in elig_all if not a.is_file]

    excl_all = [a for a in active if a.note_pk in excluded_pks]
    excl_files = [a for a in excl_all if a.is_file]
    excl_inline = [a for a in excl_all if not a.is_file]

    orphan_files = [a for a in active if a.is_file and a.note_pk not in eligible_by_pk and a.note_pk not in excluded_pks]
    all_files = [a for a in active if a.is_file]

    largest_20 = [
        {
            "note_title": eligible_by_pk[a.note_pk].title if a.note_pk in eligible_by_pk else "",
            "note_id": a.note_id,
            "filename": a.filename,
            "type": a.type_uti,
            "extension": a.extension,
            "bytes": a.bytes,
            "icloud_not_downloaded": a.icloud_not_downloaded,
            "size_source": a.size_source,
        }
        for a in sorted(elig_files, key=lambda x: (-x.bytes, x.pk))[:20]
    ]

    return {
        "generated_at": now.isoformat(),
        "date": now.astimezone().strftime("%Y-%m-%d"),
        "read_only": True,
        "notes_crosscheck": {
            "total_in_store": len(decisions),
            "eligible": len(eligible_by_pk),
            "excluded": len(decisions) - len(eligible_by_pk),
            "exclusion_reasons": dict(reasons.most_common()),
        },
        "eligible_notes": {
            "file_attachments": {
                "total_count": len(elig_files),
                "total_bytes": sum(a.bytes for a in elig_files),
                "notes_with_attachments": len({a.note_pk for a in elig_files if a.note_pk is not None}),
                "by_type": _aggregate_groups(elig_files, lambda a: a.type_uti),
                "by_extension": _aggregate_groups(elig_files, lambda a: a.extension),
                "icloud_not_downloaded": _icloud_summary(elig_files, eligible_by_pk),
                "largest_20": largest_20,
            },
            "inline_attachments": {
                "total_count": len(elig_inline),
                "notes_with_inline_attachments": len({a.note_pk for a in elig_inline if a.note_pk is not None}),
                "by_type": _aggregate_groups(elig_inline, lambda a: a.type_uti),
            },
            "all_icattachments": {
                "total_count": len(elig_all),
                "total_bytes": sum(a.bytes for a in elig_all),
                "notes_with_any_attachment": len({a.note_pk for a in elig_all if a.note_pk is not None}),
            },
        },
        "excluded_notes": {
            "file_attachments_count": len(excl_files),
            "file_attachments_bytes": sum(a.bytes for a in excl_files),
            "inline_attachments_count": len(excl_inline),
            "notes_with_file_attachments": len({a.note_pk for a in excl_files if a.note_pk is not None}),
            "notes_with_any_attachment": len({a.note_pk for a in excl_all if a.note_pk is not None}),
            "icloud_not_downloaded": _icloud_summary(excl_files, None),
        },
        "store_totals": {
            "file_attachments_count": len(all_files),
            "file_attachments_bytes": sum(a.bytes for a in all_files),
            "inline_attachments_count": len(active) - len(all_files),
            "all_icattachments_count": len(active),
            "orphan_file_attachments_count": len(orphan_files),
            "marked_for_deletion_skipped": deleted_count,
            "notes_with_file_attachments": len({a.note_pk for a in all_files if a.note_pk is not None}),
            "notes_with_any_attachment": len({a.note_pk for a in active if a.note_pk is not None}),
            "by_type": _aggregate_groups(all_files, lambda a: a.type_uti),
            "by_extension": _aggregate_groups(all_files, lambda a: a.extension),
            "icloud_not_downloaded": _icloud_summary(all_files, None),
        },
    }


def format_summary(inv: dict) -> str:
    """Render a concise human-readable summary of the attachment inventory."""
    nc = inv["notes_crosscheck"]
    ef = inv["eligible_notes"]["file_attachments"]
    ei = inv["eligible_notes"]["inline_attachments"]
    ea = inv["eligible_notes"]["all_icattachments"]
    ex = inv["excluded_notes"]
    st = inv["store_totals"]
    ic_e = ef["icloud_not_downloaded"]
    ic_s = st["icloud_not_downloaded"]

    lines = [
        f"Attachment Inventory ({inv['date']}, read-only)",
        f"Notes cross-check : {nc['total_in_store']} in store | {nc['eligible']} eligible | {nc['excluded']} excluded",
        "",
        "Eligible Corpus (export scope):",
        f"  File attachments   : {ef['total_count']} files across {ef['notes_with_attachments']} notes — {_human_bytes(ef['total_bytes'])} ({ef['total_bytes']:,} B)",
        f"  Inline attachments : {ei['total_count']} items across {ei['notes_with_inline_attachments']} notes (URLs, tables — 0 B media)",
        f"  All ICAttachments  : {ea['total_count']} items across {ea['notes_with_any_attachment']} notes",
        f"  iCloud not local   : {ic_e['count']} files (DB recorded: {_human_bytes(ic_e['db_recorded_bytes'])}, unknown size: {ic_e['size_unknown_count']})",
        "",
        "Store Totals (eligible + excluded, aggregate-only for excluded):",
        f"  Excluded notes     : {ex['file_attachments_count']} files ({_human_bytes(ex['file_attachments_bytes'])}), {ex['inline_attachments_count']} inline",
        f"  All store files    : {st['file_attachments_count']} files across {st['notes_with_file_attachments']} notes — {_human_bytes(st['file_attachments_bytes'])} ({st['file_attachments_bytes']:,} B)",
        f"  iCloud not local   : {ic_s['count']} files (DB recorded: {_human_bytes(ic_s['db_recorded_bytes'])}, unknown size: {ic_s['size_unknown_count']})",
        "",
        "By extension (eligible file attachments):",
    ]
    for ext, stats in ef["by_extension"].items():
        lines.append(f"  {ext:<12} {stats['count']:>5}  {_human_bytes(stats['bytes']):>10} ({stats['bytes']:,} B)")
    lines.append("")
    lines.append("By UTI type (eligible file attachments):")
    for uti, stats in ef["by_type"].items():
        lines.append(f"  {uti:<48} {stats['count']:>5}  {_human_bytes(stats['bytes']):>10} ({stats['bytes']:,} B)")
    lines.append("")
    lines.append("20 Largest Eligible Attachments:")
    for idx, item in enumerate(ef["largest_20"], 1):
        title = (item["note_title"] or "(untitled)").replace("\n", " ")[:36]
        fname = (item["filename"] or "(no filename)")[:36]
        flag = " [iCloud-only]" if item["icloud_not_downloaded"] else ""
        lines.append(
            f"  {idx:>2}. {_human_bytes(item['bytes']):>10}  {fname:<36}  {item['type']}  | {title} ({item['note_id']}){flag}"
        )
    return "\n".join(lines)


def _write_atomic_json(dest: Path, data: dict) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, dest)


def run_inventory(
    cfg: dict,
    *,
    out_path: Path | None = None,
    write_out: bool = True,
    notes=None,
    flags=None,
    attachments=None,
    notes_container: Path | None = notestore.NOTES_CONTAINER,
) -> tuple[dict, Path | None]:
    """Snapshot NoteStore.sqlite read-only, compute attachment inventory, and optionally write JSON."""
    run_id = new_run_id()
    qdir = _private_dir(cfg["paths"]["quarantine"] / run_id)
    _log(cfg, f"run={run_id} mode=attachments start")
    inv: dict = {}
    written_path: Path | None = None
    try:
        if notes is None or attachments is None:
            db = notestore.snapshot(_private_dir(qdir / "store"))
            if notes is None:
                notes = notestore.read_notes(db, with_bodies=False)
            if attachments is None:
                attachments = notestore.read_attachments(db, notes_container=notes_container)
        if flags is None:
            flags = inventory.scripting_flags()
        decisions = inventory.decide(notes, flags, cfg)
        inv = build_inventory(decisions, attachments)
        if write_out:
            written_path = (out_path or default_outbox_path()).expanduser()
            _write_atomic_json(written_path, inv)
        return inv, written_path
    finally:
        shutil.rmtree(qdir / "store", ignore_errors=True)
        shutil.rmtree(qdir, ignore_errors=True)
        if inv:
            ef = inv["eligible_notes"]["file_attachments"]
            _log(
                cfg,
                f"run={run_id} mode=attachments status=ok eligible_files={ef['total_count']} "
                f"eligible_bytes={ef['total_bytes']} icloud_not_local={ef['icloud_not_downloaded']['count']}",
            )
        else:
            _log(cfg, f"run={run_id} mode=attachments status=failed")
