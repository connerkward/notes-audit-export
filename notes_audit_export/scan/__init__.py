"""The deterministic scan layer: Betterleaks + Entire's redaction pipeline + detect-secrets + our structural rules.

Betterleaks (gitleaks' successor, pinned) gives typed provider-rule hits: HIGH, hold the note.

Entire (github.com/entireio/cli/redact, pinned, via tools/entire-redact) runs entropy
scoring with digest/ID exemptions, Betterleaks' provider rules, provider prefixes,
credentialed URIs, DB connection strings, shell-stdin secret literals and bounded
credential values. Our structural rules cover what is specific to personal notes
(seed phrases, prose passwords, PINs/codes, cards, bank numbers, password-manager
exports, security answers).

All three run offline. Scanner versions are pinned in config; a missing or
drifted scanner aborts the run (fail closed) rather than silently skipping a
layer. detect-secrets always runs with --no-verify: its default verification
sends candidate secrets to provider APIs, which would itself be a disclosure.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from . import structural
from .structural import HIGH, MEDIUM, REDACTION_RE

ATTACHMENT_RE = re.compile(r"\[attachment: [^\]\n]*\]")
NUMERIC_KINDS = {"payment_card", "bank_account", "high_entropy", "pin_or_code"}

# Frontmatter lines whose values are tool-generated (ids, hashes, dates) and
# carry no note content. They are excluded from every detector.
FRONTMATTER_SAFE_RE = r"^(?:note_id|source_sha256|created|modified): "
_FM_SAFE = re.compile(FRONTMATTER_SAFE_RE)

_BIN_DIRS = [Path("/opt/homebrew/bin"), Path("/usr/local/bin"), Path.home() / ".local/bin",
             Path(__file__).resolve().parents[2] / "tools/entire-redact"]


class ScannerError(RuntimeError):
    pass


@dataclass
class Finding:
    file: str           # path relative to the scanned root
    start: int          # character offsets into the file text
    end: int
    line: int
    kind: str
    severity: str
    detector: str
    value_hash: str     # sha256(value)[:12] — the allowlist key
    masked: str         # first/last 2 chars + length + hash; never the value

    def to_dict(self):
        return asdict(self)


def value_hash(value: str) -> str:
    return structural.short_hash(value, 12)


def mask(value: str) -> str:
    v = value.strip()
    h = value_hash(value)
    if len(v) <= 8:
        return f"… (len {len(v)}, #{h})"
    return f"{v[:2]}…{v[-2:]} (len {len(v)}, #{h})"


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _safe_line(text: str, offset: int) -> bool:
    ls = text.rfind("\n", 0, offset) + 1
    le = text.find("\n", offset)
    return bool(_FM_SAFE.match(text[ls: le if le != -1 else len(text)]))


def _mk(rel: str, text: str, s: int, e: int, kind: str, sev: str, det: str) -> Finding:
    val = text[s:e]
    return Finding(rel, s, e, _line_of(text, s), kind, sev, det, value_hash(val), mask(val))


def check_versions(cfg: dict) -> dict:
    want = cfg["scanners"]
    got = {}
    for tool, args in (("betterleaks", ["version"]), ("entire-redact", ["--version"]), ("detect-secrets", ["--version"])):
        # launchd jobs (the bridge) run with a minimal PATH; look in the usual install dirs too
        exe = shutil.which(tool) or next((str(d / tool) for d in _BIN_DIRS if (d / tool).exists()), "")
        if not exe:
            raise ScannerError(f"{tool} not installed (required, pinned {want[tool]}); see README")
        v = subprocess.run([exe, *args], capture_output=True, text=True).stdout.strip()
        if v != want[tool]:
            raise ScannerError(f"{tool} version {v!r} != pinned {want[tool]!r}; update the pin deliberately")
        got[tool] = exe
    return got


def _betterleaks(root: Path, exe: str) -> list[dict]:
    with tempfile.TemporaryDirectory(dir=root.parent) as td:
        conf = Path(td, "betterleaks.toml")
        conf.write_text(
            "[extend]\nuseDefault = true\n\n"
            "[[allowlists]]\ndescription = \"tool-generated frontmatter\"\nregexTarget = \"line\"\n"
            f"regexes = ['''{FRONTMATTER_SAFE_RE}''']\n\n"
            "[[allowlists]]\ndescription = \"redaction tokens\"\nregexTarget = \"secret\"\n"
            "regexes = ['''^\\[?REDACTED:(?:[a-z_]+:)?#[a-z2-7]{8}\\]?$''']\n")
        report = Path(td, "report.json")  # holds raw secrets; lives only inside quarantine, deleted on exit
        res = subprocess.run([exe, "dir", str(root), "--no-banner", "--config", str(conf), "--report-format",
                              "json", "--report-path", str(report), "--exit-code", "0", "--log-level", "error"],
                             capture_output=True, text=True)
        if res.returncode != 0:
            raise ScannerError(f"betterleaks failed: {res.stderr.strip()[:500]}")
        return json.loads(report.read_text() or "[]")


def _entire(root: Path, exe: str) -> dict[str, str]:
    res = subprocess.run([exe, str(root)], capture_output=True, text=True)
    if res.returncode != 0:
        raise ScannerError(f"entire-redact failed: {res.stderr.strip()[:500]}")
    return json.loads(res.stdout)


def entire_spans(orig: str, red: str) -> list[tuple[int, int]] | None:
    """Map Entire's REDACTED placeholders back to spans of `orig`.

    The literal text between placeholders must appear in order in `orig`; the
    gaps are the redacted spans. The result is verified by rebuilding Entire's
    output from the spans; returns None if that fails (caller holds the whole
    note: fail closed). Our own [REDACTED:kind:#hash] tokens are neutralised on
    both sides first so their word "REDACTED" is not mistaken for Entire's."""
    neutral = lambda t: REDACTION_RE.sub(lambda m: m.group().replace("REDACTED", "RXDACTED"), t)  # noqa: E731
    o, r = neutral(orig), neutral(red)
    if r == o or ENTIRE_PLACEHOLDER not in r:
        # No placeholder means Entire redacted nothing here; it can still normalise
        # whitespace/characters elsewhere, which must not make the note unmappable.
        return []
    segs = r.split(ENTIRE_PLACEHOLDER)
    if not o.startswith(segs[0]):
        return None
    spans, pos = [], len(segs[0])
    for seg in segs[1:-1]:
        if seg == "":
            continue
        j = o.find(seg, pos + 1)
        if j == -1:
            return None
        spans.append((pos, j))
        pos = j + len(seg)
    last = segs[-1]
    end = len(o) - len(last)
    if not o.endswith(last) or end <= pos:
        return None
    spans.append((pos, end))
    rebuilt, prev = [], 0
    for a, b in spans:
        rebuilt += [o[prev:a], ENTIRE_PLACEHOLDER]
        prev = b
    rebuilt.append(o[prev:])
    return spans if "".join(rebuilt) == r else None


ENTIRE_PLACEHOLDER = "REDACTED"


def _detect_secrets(root: Path, exe: str) -> dict:
    res = subprocess.run([exe, "scan", "--all-files", "--no-verify", "--exclude-lines", FRONTMATTER_SAFE_RE, "."],
                         capture_output=True, text=True, cwd=root)
    if res.returncode != 0:
        raise ScannerError(f"detect-secrets failed: {res.stderr.strip()[:500]}")
    return json.loads(res.stdout).get("results", {})


_DS_TOKEN = re.compile(r"""[^\s"'`,;:=<>()\[\]{}]+""")


def _locate_sha1(line: str, sha1: str) -> tuple[int, int] | None:
    cands = [m for m in _DS_TOKEN.finditer(line)]
    cands += list(re.finditer(r"""(?<=["'])[^"'\n]+(?=["'])""", line))
    for m in cands:
        if hashlib.sha1(m.group().encode()).hexdigest() == sha1:
            return m.start(), m.end()
    # substrings of tokens (e.g. a key embedded in a longer token)
    for m in _DS_TOKEN.finditer(line):
        tok = m.group()
        for i in range(len(tok)):
            for j in range(len(tok), i, -1):
                if j - i < 8:
                    break
                if hashlib.sha1(tok[i:j].encode()).hexdigest() == sha1:
                    return m.start() + i, m.start() + j
    return None


def scan_tree(root: Path, cfg: dict, external: bool = True) -> list[Finding]:
    """Scan every text file under root with all enabled layers."""
    root = root.resolve()
    texts: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix in (".md", ".json", ".txt", ".log", ".toml"):
            texts[str(p.relative_to(root))] = p.read_text(errors="replace")

    findings: list[Finding] = []
    cats = cfg["categories"]
    for rel, text in texts.items():
        for s, e, kind, sev, rule in structural.scan_text(text, cats):
            findings.append(_mk(rel, text, s, e, kind, sev, f"structural:{rule}"))

    if external:
        exes = check_versions(cfg)
        for leak in _betterleaks(root, exes["betterleaks"]):
            rel = os.path.relpath(leak["File"], root)
            text = texts.get(rel)
            secret = leak.get("Secret") or ""
            if text is None or not secret:
                continue
            ls = sum(len(l) for l in text.splitlines(keepends=True)[: leak["StartLine"] - 1])
            s = text.find(secret, ls)
            if s == -1:
                s = text.find(secret)
            if s == -1:
                continue
            findings.append(_mk(rel, text, s, s + len(secret), "api_key", HIGH, f"betterleaks:{leak['RuleID']}"))

        for rel, red in _entire(root, exes["entire-redact"]).items():
            text = texts.get(rel)
            if text is None:
                continue
            spans = entire_spans(text, red)
            if spans is None:
                fm = re.match(r"\A---\n.*?\n---\n", text, re.S)
                spans = [(fm.end() if fm else 0, len(text))]
                det = "entire:unmappable-whole-note"
            else:
                det = "entire:redact"
            for s_, e_ in spans:
                if text[s_:e_].strip():
                    # Entire does not say which pass fired. Typed HIGH rules (Betterleaks, detect-secrets,
                    # structural) hold the note; Entire's remaining spans are always redacted (MEDIUM) and
                    # are never sent to the model adjudicator.
                    sev = HIGH if det.endswith("whole-note") else MEDIUM
                    findings.append(_mk(rel, text, s_, e_, "secret", sev, det))

        for rel, hits in _detect_secrets(root, exes["detect-secrets"]).items():
            text = texts.get(rel)
            if text is None:
                continue
            lines = text.splitlines(keepends=True)
            for h in hits:
                n = h["line_number"]
                ls = sum(len(l) for l in lines[: n - 1])
                line = lines[n - 1] if n - 1 < len(lines) else ""
                span = _locate_sha1(line, h["hashed_secret"])
                s, e = (ls + span[0], ls + span[1]) if span else (ls, ls + len(line.rstrip("\n")))
                if REDACTION_RE.fullmatch(text[s:e].strip()):
                    continue
                sev = HIGH if h["type"] not in ("Base64 High Entropy String", "Hex High Entropy String") else MEDIUM
                findings.append(_mk(rel, text, s, e, "secret", sev, f"detect-secrets:{h['type']}"))

    tokens = {rel: [(m.start(), m.end()) for m in REDACTION_RE.finditer(t)] for rel, t in texts.items()}
    attach = {rel: [(m.start(), m.end()) for m in ATTACHMENT_RE.finditer(t)] for rel, t in texts.items()}

    def ours(f):
        # a piece of one of our own [REDACTED:kind:#hash] tokens, possibly with markup around it
        # (e.g. **[REDACTED:…]**): nothing alphanumeric remains outside the tokens
        t = texts[f.file]
        inside = [(max(a, f.start), min(b, f.end)) for a, b in tokens[f.file] if a < f.end and f.start < b]
        if not inside:
            return False
        rest, pos = [], f.start
        for a, b in sorted(inside):
            rest.append(t[pos:a])
            pos = b
        rest.append(t[pos:f.end])
        return not re.search(r"[A-Za-z0-9]", "".join(rest))

    def in_attachment_name(f):
        # Attachment file names are full of long numeric/random runs (e.g. 123..._n.jpg) that pass
        # card checksums or entropy tests. Number- and entropy-shaped detectors skip them; keyword
        # rules (password: …) and provider-rule hits still apply. (Conner, review 2026-12-09.)
        return (f.kind in NUMERIC_KINDS or "entropy" in f.detector.lower() or f.detector.startswith("entire:")) \
            and any(a <= f.start and f.end <= b for a, b in attach[f.file])

    return [f for f in findings if not _safe_line(texts[f.file], f.start) and not ours(f)
            and not in_attachment_name(f)]
