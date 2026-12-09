"""Masked audit report. Values never appear: only type, location, mask, hash."""
from __future__ import annotations

import json
from collections import defaultdict

from .scan.structural import HIGH


def _label(note, findings_for_note) -> str:
    title_hit = any(f.line in (2, 3) for _, f, _ in findings_for_note)
    title = "(title withheld: contains a finding)" if title_hit else (note.title[:60] or "(untitled)")
    return f"`p{note.pk}` {title} — {note.folder_path or '(no folder)'}"


def render(run_id, mode, man, index, plan, annotated, counts) -> str:
    by_note = defaultdict(list)
    for fid, f, action in annotated:
        by_note[f.file].append((fid, f, action))
    out = [
        f"# Notes audit report · run {run_id} · mode {mode}",
        "",
        f"- notes in store: {man['total_in_store']} · eligible: {man['eligible']} · excluded before staging: {man['excluded']}",
        f"- exclusion reasons: " + ", ".join(f"{k} ({v})" for k, v in man["exclusion_reasons"].items()),
        f"- after audit: release {counts.get('release', 0)} · held {counts.get('held', 0)} · excluded {counts.get('excluded', 0)}",
        f"- findings: {len(annotated)}",
        "",
        "> **Attachments are not covered.** Images, PDFs, scans, drawings and files are neither exported nor scanned;",
        "> each appears only as an `[attachment: name]` placeholder.",
        "",
        "Values are never shown. Each finding lists type, detector, line, a mask (first/last 2 chars, length) and the",
        "value hash. To act on a finding, add one line under `[decisions]` in your notes-export.toml:",
        "",
        "```toml",
        '"<finding id>" = "redact"      # or "exclude" (drop the note) or "allowlist" (keep the value)',
        "```",
        "",
    ]
    order = sorted(by_note, key=lambda rel: (plan[rel]["action"] != "held",
                                             not any(f.severity == HIGH for _, f, _ in by_note[rel]), rel))
    for rel in order:
        items = by_note[rel]
        note = index[rel]
        out.append(f"## [{plan[rel]['action'].upper()}] {_label(note, items)}")
        out.append("")
        out.append("| id | severity | type | detector | line | mask | action |")
        out.append("|---|---|---|---|---|---|---|")
        for fid, f, action in sorted(items, key=lambda x: (x[1].severity != HIGH, x[1].line)):
            out.append(f"| `{fid}` | {f.severity} | {f.kind} | {f.detector} | {f.line} | {f.masked} | {action} |")
        out.append("")
    return "\n".join(out) + "\n"


def findings_json(index, annotated) -> str:
    rows = []
    for fid, f, action in annotated:
        d = f.to_dict()
        d.update(id=fid, note_id=index[f.file].note_id, action=action)
        d.pop("start"), d.pop("end")
        rows.append(d)
    return json.dumps(rows, indent=1)
