"""Step 0: inventory and eligibility.

Two independent sources must BOTH clear a note before it is eligible:

  * Notes.app's scripting interface (JXA): `password protected`, `shared`, and
    folder membership (Recently Deleted). This is what the bridge uses.
  * NoteStore.sqlite: ZISPASSWORDPROTECTED, ZCRYPTOTAG, folder type 1 (trash),
    ZMARKEDFORDELETION, share data on the note or any ancestor folder.

Any disagreement is resolved toward exclusion. A note the scripting interface
cannot see at all is excluded. This is a fail-closed AND, not an OR.
"""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass

from .notestore import StoreNote

_JXA = r"""
function run() {
  const N = Application('Notes');
  const notes = N.notes;
  const ids = notes.id(), locked = notes.passwordProtected(), shared = notes.shared();
  const folderOf = {};
  N.accounts().forEach(acc => {
    const fs = acc.folders;
    const fids = fs.id(), fnames = fs.name();
    fids.forEach((fid, i) => {
      acc.folders.byId(fid).notes.id().forEach(nid => { folderOf[nid] = fnames[i]; });
    });
  });
  const out = {};
  ids.forEach((id, i) => {
    const prev = out[id] || {locked: false, shared: false};
    // the collection can list a note more than once; OR the flags together
    out[id] = {locked: prev.locked || !!locked[i], shared: prev.shared || !!shared[i], folder: folderOf[id] || null};
  });
  return JSON.stringify(out);
}
"""

TRASH_FOLDER_NAMES = {"Recently Deleted"}


def scripting_flags(timeout: int = 300) -> dict[str, dict]:
    res = subprocess.run(["osascript", "-l", "JavaScript", "-"], input=_JXA,
                         capture_output=True, text=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"Notes scripting inventory failed: {res.stderr.strip()}")
    return json.loads(res.stdout)


@dataclass
class Decision:
    note: StoreNote
    eligible: bool
    reasons: list[str]


def decide(notes: list[StoreNote], flags: dict[str, dict], cfg: dict) -> list[Decision]:
    excl = cfg["exclude"]
    out = []
    for n in notes:
        r = []
        f = flags.get(n.note_id)
        if f is None:
            r.append("not visible to Notes scripting")
        else:
            if f["locked"]:
                r.append("locked (scripting)")
            if f["shared"] and excl["shared_notes"]:
                r.append("shared (scripting)")
            if f.get("folder") in TRASH_FOLDER_NAMES:
                r.append("recently deleted (scripting)")
        if n.password_protected or n.encrypted:
            r.append("locked (store)")
        if n.in_trash or n.marked_for_deletion:
            r.append("recently deleted (store)")
        if n.shared and excl["shared_notes"]:
            r.append("shared (store)")
        if not n.has_data:
            r.append("no body data")
        top = n.folder_path.split("/")[0]
        if excl["folders"] and (n.folder_path in excl["folders"] or top in excl["folders"]):
            r.append("folder excluded by config")
        if cfg["include"]["folders"] and not (n.folder_path in cfg["include"]["folders"]
                                              or top in cfg["include"]["folders"]):
            r.append("folder not in include list")
        out.append(Decision(n, not r, r))
    return out


def manifest(decisions: list[Decision]) -> dict:
    """Counts, folders, sizes and ids only; never bodies or titles of excluded notes."""
    from collections import Counter
    eligible = [d for d in decisions if d.eligible]
    reasons = Counter(reason for d in decisions for reason in d.reasons)
    folders = Counter(d.note.folder_path for d in eligible)
    return {
        "total_in_store": len(decisions),
        "eligible": len(eligible),
        "excluded": len(decisions) - len(eligible),
        "exclusion_reasons": dict(reasons.most_common()),
        "eligible_by_folder": dict(sorted(folders.items())),
        "eligible_markdown_bytes": sum(len((d.note.markdown or "").encode()) for d in eligible),
        "eligible_note_ids": [d.note.note_id for d in eligible],
        "excluded_note_ids": [d.note.note_id for d in decisions if not d.eligible],
    }
