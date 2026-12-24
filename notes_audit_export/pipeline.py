"""Steps 0-7 of the spec, all on this Mac.

    inventory -> stage (quarantine) -> scan -> gate -> redact -> re-scan -> release

Nothing is written outside the quarantine directory until the re-scan of the
finished output (notes + report + manifest + run log) comes back clean.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import extract, inventory, notestore, report
from .scan import Finding, scan_tree
from .scan.structural import ATTACHMENT_HEADING, HIGH, MEDIUM, short_hash

RAW_CONFIRM = "I understand this exports secrets"
# Conner 2026-12-09 (Q10 A): text-only v1 is fine as long as whoever consumes the export knows it.
ATTACHMENT_NOTICE = ("Attachments (images, PDFs, scans, drawings, files) are NOT exported and NOT scanned: each appears "
                     "only as an [attachment: name] placeholder. Text inside images (OCR) and QR codes is not covered.")
ATTACHMENT_TEXT_NOTICE = (
    "Attachment files are NOT exported; each appears as an [attachment: name] placeholder. Text and QR codes read from {with_text} "
    "images and PDFs are at the end of their notes, scanned like the rest; machine reading can miss or misread text. No text in "
    "{no_text}; not read: {not_read} (not on this Mac, locked, broken, or another file type).")
_FM_END = re.compile(r"\A---\n.*?\n---\n", re.S)


@dataclass
class RunResult:
    run_id: str
    mode: str
    status: str                      # inventory | audited | released | blocked | failed
    quarantine_dir: Path
    release_dir: Path | None = None
    counts: dict = field(default_factory=dict)
    message: str = ""
    notice: str = ATTACHMENT_NOTICE


def new_run_id() -> str:
    # not a bare 14-digit run: that shape can pass the card checksum in our own report
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%SZ")


def _private_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)
    return p


def finding_id(note_id: str, value_hash: str) -> str:
    return short_hash(f"{note_id}|{value_hash}", 10)


def _slug(s: str, n: int = 50) -> str:
    s = re.sub(r"[^\w\- ]+", "", s, flags=re.U).strip().replace(" ", "-")
    return (s[:n].strip("-") or "untitled")


def _frontmatter(n: notestore.StoreNote, body: str) -> str:
    fm = {
        "title": json.dumps(n.title, ensure_ascii=False),
        "folder": json.dumps(n.folder_path, ensure_ascii=False),
        "account": json.dumps(n.account, ensure_ascii=False),
        "created": n.created or "null",
        "modified": n.modified or "null",
        "note_id": n.note_id,
        "source_sha256": hashlib.sha256(body.encode()).hexdigest(),
    }
    return "---\n" + "".join(f"{k}: {v}\n" for k, v in fm.items()) + "---\n"


def _log(cfg: dict, line: str) -> str:
    entry = f"{datetime.now().isoformat(timespec='seconds')} {line}"
    log = cfg["paths"]["log"]
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "a") as f:
        f.write(entry + "\n")
    return entry


# ------------------------------------------------------------------ steps 0-1


def collect(cfg: dict, qdir: Path, with_bodies: bool, notes=None, flags=None, attachments=None):
    """Inventory. `notes`/`flags`/`attachments` may be injected (tests); otherwise read live."""
    if notes is None:
        db = notestore.snapshot(_private_dir(qdir / "store"))
        notes = notestore.read_notes(db, with_bodies=with_bodies)
        if with_bodies and cfg["attachments"]["text"] and attachments is None:
            attachments = notestore.read_attachments(db)
    if flags is None:
        flags = inventory.scripting_flags()
    decisions = inventory.decide(notes, flags, cfg)
    man = inventory.manifest(decisions)
    (qdir / "manifest.json").write_text(json.dumps(man, indent=1))
    return [d.note for d in decisions if d.eligible], man, attachments or []


def stage(notes, qdir: Path, extra: dict | None = None) -> tuple[dict[str, notestore.StoreNote], dict[str, list[tuple[int, int]]]]:
    """Write the notes. `extra`: note pk -> [(file name, text)] read from its attachments; also returns where each of those is."""
    staged = _private_dir(qdir / "staged")
    index, blocks = {}, {}
    for n in notes:
        body = n.markdown or ""
        rel = f"p{n.pk}.md"
        text = _frontmatter(n, body) + body
        for i, (name, got) in enumerate((extra or {}).get(n.pk, [])):
            text = text.rstrip("\n") + (f"\n\n{ATTACHMENT_HEADING}" if i == 0 else "") + f"\n\n### {name}\n\n"
            blocks.setdefault(rel, []).append((len(text), len(text) + len(got)))
            text += got + "\n"
        (staged / rel).write_text(text)
        index[rel] = n
    return index, blocks


def withhold(plan: dict, blocks: dict, qdir: Path) -> int:
    """A finding inside the text of one attachment takes all of that text out. Reading can split or garble a secret, and then the
    detectors see only part of it."""
    from .scan import _mk
    n = 0
    for rel, spans in blocks.items():
        red = plan[rel]["redact"]
        hit = [(s, e) for s, e in spans if any(f.start < e and s < f.end for f in red)]
        text = (qdir / "staged" / rel).read_text() if hit else ""
        red += [_mk(rel, text, s, e, "attachment_text", MEDIUM, "attachment-with-finding") for s, e in hit]
        n += len(hit)
    return n


# ------------------------------------------------------------------ steps 4-5


def gate(findings: list[Finding], index: dict, cfg: dict, resolve_high: str | None):
    """Return (per-note plan, annotated findings).

    plan[rel] = {"action": release|held|excluded, "redact": [Finding...]}.
    """
    pol = cfg["policy"]
    allow = set(pol.get("allowlist", []))
    decisions = cfg.get("decisions", {})
    plan = {rel: {"action": "release", "redact": [], "why": []} for rel in index}
    annotated = []
    for f in findings:
        note = index[f.file]
        fid = finding_id(note.note_id, f.value_hash)
        dec = decisions.get(fid)
        if f.value_hash in allow or dec == "allowlist":
            annotated.append((fid, f, "allowlisted"))
            continue
        p = plan[f.file]
        note_dec = decisions.get(note.note_id)
        if note_dec == "exclude" or dec == "exclude":
            p["action"] = "excluded"
            annotated.append((fid, f, "exclude note"))
        elif f.severity == HIGH and dec != "redact" and resolve_high != "redact":
            if resolve_high == "exclude":
                p["action"] = "excluded"
                annotated.append((fid, f, "exclude note (--resolve-high)"))
            else:
                if p["action"] == "release":
                    p["action"] = "held"
                p["redact"].append(f)
                annotated.append((fid, f, "HELD — reviewer unsure" if dec == "unsure" else "HELD — needs decision"))
        elif f.severity != HIGH and pol["medium"] == "quarantine" and dec != "redact":
            if p["action"] == "release":
                p["action"] = "held"
            p["redact"].append(f)
            annotated.append((fid, f, "HELD — policy medium=quarantine"))
        else:
            p["redact"].append(f)
            annotated.append((fid, f, "redact"))
    for rel, note in index.items():
        if decisions.get(note.note_id) == "exclude":
            plan[rel]["action"] = "excluded"
    return plan, annotated


def redact(text: str, spans: list[Finding]) -> tuple[str, list[dict]]:
    fm = _FM_END.match(text)
    body_start = fm.end() if fm else 0
    rank = {HIGH: 0}
    # A redacted value is redacted everywhere it occurs in the note, not only where a detector
    # pointed (e.g. a Markdown link repeats the same URL as text and as target).
    extra = []
    for f in spans:
        val = text[f.start:f.end]
        if len(val.strip()) < 3 or (f.start == 0 and f.end == len(text)):
            continue
        # whole-token matches only, so a short value is not cut out of a longer number or word;
        # this also covers the front-matter title, which repeats the note's first line
        for m in re.finditer(r"(?<![\w])" + re.escape(val) + r"(?![\w])", text):
            if m.start() != f.start:
                extra.append(Finding(f.file, m.start(), m.end(), text.count("\n", 0, m.start()) + 1, f.kind,
                                     f.severity, f.detector + "+repeat", f.value_hash, f.masked))
    spans = list(spans) + extra
    spans = sorted(spans, key=lambda f: (f.start, rank.get(f.severity, 1)))
    merged: list[list] = []
    for f in spans:
        s = f.start if f.start >= body_start or f.end <= body_start else body_start  # whole-note spans keep frontmatter
        if merged and s < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], f.end)
            if rank.get(f.severity, 1) < rank.get(merged[-1][2].severity, 1):
                merged[-1][2] = f
        else:
            merged.append([s, f.end, f])
    out, pos, rmap = [], 0, []
    for s, e, f in merged:
        h = short_hash(text[s:e], 8)
        out.append(text[pos:s])
        out.append(f"[REDACTED:#{h}]")  # no type word: "password:" inside a token trips keyword scanners
        rmap.append({"type": f.kind, "hash": h, "line": f.line, "detector": f.detector})
        pos = e
    out.append(text[pos:])
    return "".join(out), rmap


# ------------------------------------------------------------------ run


def run(cfg: dict, mode: str, resolve_high: str | None = None, raw_confirm: str = "",
        notes=None, flags=None, run_id: str | None = None, external: bool = True,
        model_layer: bool | None = None, reuse_model: str | None = None, attachments=None) -> RunResult:
    run_id = run_id or new_run_id()
    qdir = _private_dir(cfg["paths"]["quarantine"] / run_id)
    res = RunResult(run_id, mode, "failed", qdir)
    _log(cfg, f"run={run_id} mode={mode} start")
    try:
        if mode == "inventory":
            _, man, _ = collect(cfg, qdir, with_bodies=False, notes=notes, flags=flags)
            res.status, res.counts = "inventory", {k: man[k] for k in ("total_in_store", "eligible", "excluded")}
            return res
        if mode == "export-raw" and raw_confirm != RAW_CONFIRM:
            raise SystemExit(f'export-raw needs --confirm-raw "{RAW_CONFIRM}"')

        if cfg["output"]["encrypt_to"] and not shutil.which("age"):
            raise extract.ExtractError("output.encrypt_to is set but the `age` program is not installed")
        if cfg["attachments"]["text"]:
            extract.backend()           # say so before the work, not after
        eligible, man, attachments = collect(cfg, qdir, with_bodies=True, notes=notes, flags=flags, attachments=attachments)
        extra = {}
        if cfg["attachments"]["text"]:
            extra, astats = extract.for_notes(attachments, {n.pk for n in eligible}, log=lambda m: _log(cfg, f"run={run_id} {m}"))
            res.counts["attachments"] = astats
            res.notice = ATTACHMENT_TEXT_NOTICE.format(**astats, not_read=sum(
                astats[k] for k in ("other_type", "not_on_this_mac", "locked", "failed")))
        man["notice"] = res.notice
        index, blocks = stage(eligible, qdir, extra)

        if mode == "export-raw":
            _log(cfg, f"run={run_id} OVERRIDE export-raw confirmed; releasing {len(index)} notes UNSCANNED")
            cand, _ = _build(cfg, qdir, index, {rel: {"action": "release", "redact": []} for rel in index}, [],
                             man, [], run_id, mode)
            return _release(cfg, res, cand, len(index))

        findings = scan_tree(qdir / "staged", cfg, external=external)
        dismissed: list[Finding] = []
        use_model = cfg["model"]["enabled"] if model_layer is None else model_layer
        if use_model:
            from . import model
            texts = {rel: (qdir / "staged" / rel).read_text() for rel in index}
            findings, dismissed, mstats = model.run_layer(texts, findings, cfg,
                                                          log=lambda m: print(_log(cfg, f"run={run_id} {m}"),
                                                                              file=sys.stderr, flush=True))
            res.counts["model"] = mstats
        elif reuse_model:
            findings, dismissed, n_new = _reuse_model(cfg, reuse_model, qdir, index, findings)
            res.counts["model"] = {"reused_from": reuse_model, "added": n_new, "dismissed": len(dismissed)}
            _log(cfg, f"run={run_id} model layer REUSED from {reuse_model}: +{n_new} spans, {len(dismissed)} dismissals")
        else:
            _log(cfg, f"run={run_id} model layer SKIPPED")
        plan, annotated = gate(findings, index, cfg, resolve_high)
        if blocks:
            res.counts["attachments"]["withheld"] = withhold(plan, blocks, qdir)
        annotated += [(finding_id(index[f.file].note_id, f.value_hash), f,
                       f"dismissed by adjudicator ({cfg['model']['adjudicator']})") for f in dismissed]
        dismissed_keys = {(index[f.file].note_id, f.value_hash) for f in dismissed}
        counts = {a: sum(1 for p in plan.values() if p["action"] == a) for a in ("release", "held", "excluded")}
        res.counts.update({"eligible": len(index), "findings": len(findings), "dismissed": len(dismissed), **counts})

        if mode == "audit-only":
            (qdir / "report.md").write_text(report.render(run_id, mode, man, index, plan, annotated, res.counts))
            (qdir / "findings.json").write_text(report.findings_json(index, annotated))
            res.status = "audited"
            res.message = f"report: {qdir / 'report.md'}"
            return res

        cand, released = _build(cfg, qdir, index, plan, annotated, man, findings, run_id, mode)
        residual = _residual(scan_tree(cand, cfg, external=external), released, cfg, dismissed_keys)
        if residual:
            (qdir / "residual.json").write_text(json.dumps([f.to_dict() for f in residual], indent=1))
            res.status = "blocked"
            res.message = f"re-scan of the finished output found {len(residual)} issue(s); nothing released. See {qdir / 'residual.json'}"
            return res
        return _release(cfg, res, cand, counts["release"])
    finally:
        # the snapshot holds every note (locked ones included, encrypted); never keep it past the run
        shutil.rmtree(qdir / "store", ignore_errors=True)
        _log(cfg, f"run={run_id} mode={mode} status={res.status} counts={json.dumps(res.counts)}")


def _reuse_model(cfg, prev_run: str, qdir: Path, index: dict, findings: list[Finding]):
    """Carry a previous run's model-layer results into this run without recomputing them:
    its GLiNER / sweep findings are re-added and its adjudicator dismissals re-applied, but
    only for notes whose body is identical to that run's (an edited note gets only this
    run's deterministic findings). Frontmatter may differ (e.g. a renamed folder); offsets
    are shifted by the frontmatter length difference. Findings without stored offsets
    (older runs) are re-located on their recorded line by their value hash."""
    from .scan import _mk
    from .scan.structural import short_hash
    prev = cfg["paths"]["quarantine"] / prev_run
    rows = json.loads((prev / "findings.json").read_text())

    def split(t):
        m = _FM_END.match(t)
        return (m.end() if m else 0), t[(m.end() if m else 0):]

    same = {}   # rel -> (new text, old text, offset delta)
    for rel in index:
        old_p = prev / "staged" / rel
        if not old_p.exists():
            continue
        old_t, new_t = old_p.read_text(), (qdir / "staged" / rel).read_text()
        (ob, obody), (nb, nbody) = split(old_t), split(new_t)
        if obody == nbody:
            same[rel] = (new_t, old_t, nb - ob)

    def locate(old_t, line, vhash):
        lines = old_t.splitlines(keepends=True)
        if not 0 < line <= len(lines):
            return None
        base = sum(len(l) for l in lines[: line - 1])
        L = lines[line - 1]
        for i in range(len(L)):
            for j in range(len(L), i, -1):
                if short_hash(L[i:j], 12) == vhash:
                    return base + i, base + j
        # the value may span a line break: search the whole note, nearest the recorded line first
        for i in sorted(range(len(old_t)), key=lambda k: abs(k - base)):
            for j in range(i + 1, min(len(old_t), i + 300) + 1):
                if short_hash(old_t[i:j], 12) == vhash:
                    return i, j
        return None

    have = {(f.file, f.start, f.end) for f in findings}
    added, dismissed_keys = 0, set()
    for r in rows:
        rel = r["file"]
        if rel not in same:
            continue
        new_t, old_t, delta = same[rel]
        span = (r["start"], r["end"]) if "start" in r else locate(old_t, r["line"], r["value_hash"])
        if not span:
            continue
        s, e = span[0] + delta, span[1] + delta
        if r["action"].startswith("dismissed"):
            dismissed_keys.add((rel, s, e))
        elif r["detector"].startswith(("gliner:", "llm-sweep:")) and (rel, s, e) not in have:
            findings.append(_mk(rel, new_t, s, e, r["kind"], r["severity"], r["detector"]))
            have.add((rel, s, e))
            added += 1
    dismissed = [f for f in findings if (f.file, f.start, f.end) in dismissed_keys and f.severity != HIGH]
    kept = [f for f in findings if f not in dismissed]
    return kept, dismissed, added


def _build(cfg, qdir, index, plan, annotated, man, findings, run_id, mode):
    cand = qdir / "candidate"
    if cand.exists():
        shutil.rmtree(cand)
    notes_dir = _private_dir(cand / "notes")
    rmaps = {}
    title_hit = {f.file for f in findings if f.line == 2}  # line 2 = frontmatter title
    folder_hit = {f.file for f in findings if f.line == 3}
    released = {}
    for rel, n in index.items():
        p = plan[rel]
        if p["action"] != "release":
            continue
        text = (qdir / "staged" / rel).read_text()
        text, rmap = redact(text, p["redact"])
        if rmap:
            rmaps[n.note_id] = rmap
        folder = "_redacted-folder" if rel in folder_hit else "/".join(_slug(x, 60) for x in n.folder_path.split("/"))
        name = f"p{n.pk}" + ("" if rel in title_hit else f"-{_slug(n.title)}") + ".md"
        out = notes_dir / folder / name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        released[n.note_id] = str(out.relative_to(cand))
    # local-only audit trail: hash -> type -> location, never values
    (qdir / "redaction-map.json").write_text(json.dumps(rmaps, indent=1))
    counts = {a: sum(1 for p in plan.values() if p["action"] == a) for a in ("release", "held", "excluded")}
    (cand / "report.md").write_text(report.render(run_id, mode, man, index, plan, annotated, counts))
    (cand / "findings.json").write_text(report.findings_json(index, annotated))
    public_man = {k: v for k, v in man.items() if k not in ("excluded_note_ids",)}
    public_man["released_note_ids"] = sorted(released)
    (cand / "manifest.json").write_text(json.dumps(public_man, indent=1))
    # the run log travels with the output so it is part of the self-scan
    log = cfg["paths"]["log"]
    lines = [l for l in log.read_text().splitlines() if f"run={run_id}" in l] if log.exists() else []
    (cand / "run.log").write_text("\n".join(lines) + "\n")
    return cand, released


def _residual(findings: list[Finding], released: dict, cfg: dict, dismissed_keys=frozenset()) -> list[Finding]:
    """Findings in the finished output that no decision accounts for."""
    allow = set(cfg["policy"].get("allowlist", []))
    decisions = cfg.get("decisions", {})
    by_path = {v: k for k, v in released.items()}
    out = []
    for f in findings:
        note_id = by_path.get(f.file)
        if (f.value_hash in allow or (note_id, f.value_hash) in dismissed_keys
                or (note_id and decisions.get(finding_id(note_id, f.value_hash)) == "allowlist")):
            continue
        out.append(f)
    return out


def _encrypt(src: Path, dest: Path, recipient: str) -> None:
    """tar | age. Only a public key is used, so there is no secret to handle; the plain tar never touches the disk."""
    part = dest.with_name(dest.name + ".part")
    p = subprocess.Popen(["age", "-r", recipient, "-o", str(part)], stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        with tarfile.open(fileobj=p.stdin, mode="w|") as tar:
            tar.add(src, arcname=dest.name.removesuffix(".tar.age"))
    except BrokenPipeError:
        pass                            # age ended early: its exit code tells
    try:
        err = p.communicate()[1].decode(errors="replace").strip()       # closes the pipe, which ends the archive
    except BrokenPipeError:
        err = ""
    if p.wait() != 0:
        part.unlink(missing_ok=True)
        raise extract.ExtractError(f"age could not encrypt the export, nothing released: {err[:300]}")
    os.replace(part, dest)


def _release(cfg, res: RunResult, cand: Path, n: int) -> RunResult:
    dest = cfg["paths"]["release"] / res.run_id
    dest.parent.mkdir(parents=True, exist_ok=True)
    if cfg["output"]["encrypt_to"]:
        dest = dest.with_name(f"{res.run_id}.tar.age")
        _encrypt(cand, dest, cfg["output"]["encrypt_to"])
        shutil.rmtree(cand)
    else:
        shutil.move(str(cand), dest)
    res.status, res.release_dir = "released", dest
    res.counts.setdefault("release", n)
    res.message = f"released {n} notes to {dest}"
    return res
