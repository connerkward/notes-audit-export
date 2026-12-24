"""Text and QR codes inside image and PDF attachments, read on this machine (NAE-1).

What is read here becomes part of the staged note, so every scan, gate and re-scan step covers it. A file that cannot be read
only means its text is not in the export; nothing unread is ever released. Reader: Apple's Vision on a Mac (`[attachments]`
extra), else the `tesseract`, `pdftotext`, `pdftoppm` and `zbarimg` programs.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DPI = 300          # what Tesseract's own guide asks for; below it small print is lost
FILE_TIMEOUT = 300  # seconds for one program call, so that one broken file cannot stall a run


class ExtractError(RuntimeError):
    pass


def backend() -> str:
    if sys.platform == "darwin":
        try:
            import Quartz  # noqa: F401
            import Vision  # noqa: F401
            return "vision"
        except ImportError:
            pass
    missing = [t for t in ("tesseract", "pdftotext", "pdftoppm", "zbarimg") if not shutil.which(t)]
    if missing:
        raise ExtractError("reading attachments needs " + ("`uv tool install -e '.[attachments]'` on a Mac, or " if sys.platform == "darwin" else "")
                           + f"these programs: {', '.join(missing)}")
    return "tesseract"


def kind(path: Path) -> str | None:
    """"pdf", "image" or None, from the first bytes: Notes file names often have no or a wrong extension."""
    try:
        with open(path, "rb") as f:
            h = f.read(16)
    except OSError:
        return None
    if h.startswith(b"%PDF"):
        return "pdf"
    if (h.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"II*\0", b"MM\0*", b"BM")) or (h[:4] == b"RIFF" and h[8:12] == b"WEBP")
            or (h[4:8] == b"ftyp" and h[8:12] in (b"heic", b"heix", b"heim", b"heis", b"hevc", b"mif1", b"msf1", b"avif"))):
        return "image"
    return None


def rows(boxes: list[tuple[str, float, float, float]]) -> str:
    """(text, left, middle, height) with y growing downwards -> lines. A label and its value in two columns are two boxes on one
    row; they must end up on one line, or the rules for "password: value" cannot see them."""
    out: list[tuple[float, float, list]] = []
    for t, x, y, h in sorted(boxes, key=lambda b: b[2]):
        if out and abs(y - out[-1][0]) < min(h, out[-1][1]) / 2:
            out[-1][2].append((x, t))
        else:
            out.append((y, h, [(x, t)]))
    return "\n".join(" ".join(t for _, t in sorted(r)) for _, _, r in out)


# --------------------------------------------------------------- programs


def _run(*cmd, ok=(0,)) -> str:
    r = subprocess.run([str(c) for c in cmd], capture_output=True, timeout=FILE_TIMEOUT, env={**os.environ, "OMP_THREAD_LIMIT": "1"})
    if r.returncode not in ok:
        raise ExtractError(f"{cmd[0]} exit {r.returncode}")   # never its output: it can quote the file
    return r.stdout.decode("utf-8", "replace")


def _codes(img: Path) -> list[str]:
    return [c for c in _run("zbarimg", "-q", "--raw", img, ok=(0, 4)).splitlines() if c.strip()]   # 4 = no code found


def _tesseract(path: Path, what: str) -> tuple[str, list[str]]:
    if what == "image":
        return _run("tesseract", path, "stdout"), _codes(path)
    pages = _run("pdftotext", "-layout", path, "-").split("\f")
    text, codes = [], []
    with tempfile.TemporaryDirectory() as td:
        os.chmod(td, 0o700)
        _run("pdftoppm", "-r", DPI, "-png", path, Path(td, "p"))
        for i, img in enumerate(sorted(Path(td).glob("p*.png"))):
            layer = pages[i] if i < len(pages) else ""
            text.append(layer if layer.strip() else _run("tesseract", img, "stdout"))
            codes += _codes(img)
    return "\n".join(text), codes


# --------------------------------------------------------------- Vision (Mac)


def _vision_ask(handler) -> tuple[str, list[str]]:
    import Vision
    ocr = Vision.VNRecognizeTextRequest.alloc().init()
    ocr.setRecognitionLevel_(Vision.VNRequestTextRecognitionLevelAccurate)
    ocr.setUsesLanguageCorrection_(False)       # it "corrects" codes and passwords into words
    if ocr.respondsToSelector_("setAutomaticallyDetectsLanguage:"):
        ocr.setAutomaticallyDetectsLanguage_(True)
    bar = Vision.VNDetectBarcodesRequest.alloc().init()
    ok, _ = handler.performRequests_error_([ocr, bar], None)
    if not ok:
        raise ExtractError("Vision could not read the image")
    boxes = []
    for o in ocr.results() or []:
        c, b = o.topCandidates_(1), o.boundingBox()
        if c:
            boxes.append((str(c[0].string()), b.origin.x, 1 - b.origin.y - b.size.height / 2, b.size.height))
    return rows(boxes), [str(o.payloadStringValue()) for o in bar.results() or [] if o.payloadStringValue()]


def _vision(path: Path, what: str) -> tuple[str, list[str]]:
    import objc
    import Quartz
    import Vision
    from Foundation import NSURL
    url = NSURL.fileURLWithPath_(str(path))
    with objc.autorelease_pool():
        if what == "image":
            return _vision_ask(Vision.VNImageRequestHandler.alloc().initWithURL_options_(url, None))
        doc = Quartz.PDFDocument.alloc().initWithURL_(url)
        if doc is None or doc.isLocked():
            raise ExtractError("PDF cannot be opened")
        text, codes = [], []
        for i in range(doc.pageCount()):
            with objc.autorelease_pool():
                page = doc.pageAtIndex_(i)
                size = page.boundsForBox_(Quartz.kPDFDisplayBoxMediaBox).size
                img = page.thumbnailOfSize_forBox_((size.width * DPI / 72, size.height * DPI / 72), Quartz.kPDFDisplayBoxMediaBox)
                seen, found = _vision_ask(Vision.VNImageRequestHandler.alloc().initWithData_options_(img.TIFFRepresentation(), None))
                layer = str(page.string() or "")
                text.append(layer if layer.strip() else seen)
                codes += found
        return "\n".join(text), codes


# --------------------------------------------------------------- notes


def read(path: Path, how: str) -> str | None:
    """Text of one file, codes on their own lines at the end; "" = nothing in it, None = not an image or PDF."""
    what = kind(path) if path.is_file() else None
    if what is None:
        return None
    text, codes = (_vision if how == "vision" else _tesseract)(path, what)
    lines = [s.rstrip() for s in text.replace("\f", "\n").splitlines() if s.strip()]
    return "\n".join(lines + [f"QR code: {c}" for c in dict.fromkeys(codes)])


def for_notes(attachments, eligible_pks: set[int], log=lambda m: None) -> tuple[dict[int, list[tuple[str, str]]], dict]:
    """note pk -> [(file name, text)] for eligible notes only, and counts. Never opens a file that is only in iCloud:
    opening it would download it."""
    how = backend()
    by_pk = {a.pk: a for a in attachments}
    todo, n = [], Counter()
    for a in attachments:
        note = a.note_pk if a.note_pk is not None else getattr(by_pk.get(a.parent_pk), "note_pk", None)   # pages of a scan
        if note not in eligible_pks or not a.is_file or a.marked_for_deletion:
            continue
        if a.encrypted:
            n["locked"] += 1
        elif a.icloud_not_downloaded or a.path is None:
            n["not_on_this_mac"] += 1
        else:
            todo.append((note, a))

    def one(item):
        try:
            return read(item[1].path, how)
        except Exception as e:      # one broken file must not end the run
            return e

    out: dict[int, list[tuple[str, str]]] = {}
    with ThreadPoolExecutor(max(1, (os.cpu_count() or 1) - 2)) as pool:     # leaves two cores, like the GLiNER workers
        for (note, a), got in zip(todo, pool.map(one, todo)):
            if isinstance(got, Exception):
                n["failed"] += 1
                log(f"attachment p{a.pk} not read: {type(got).__name__}")
            elif got is None:
                n["other_type"] += 1
            elif not got:
                n["no_text"] += 1
            else:
                n["with_text"] += 1
                out.setdefault(note, []).append((" ".join((a.filename or a.type_uti).split()), got))
    return out, {"reader": how, **{k: n[k] for k in ("with_text", "no_text", "other_type", "not_on_this_mac", "locked", "failed")}}
