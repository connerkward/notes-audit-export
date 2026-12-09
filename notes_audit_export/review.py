"""Local review page for findings that need a human decision (spec step 4).

    notes-audit-export review [--run <run-id>] [--all]

Serves on 127.0.0.1 only, or with --tailscale on this Mac's tailnet address only
(never 0.0.0.0 / the LAN: the page shows note context). Each
finding is shown with ±2 lines of context and the value MASKED to its
character shape. Buttons write to ~/.notes-audit-export/decisions.json, which
`run` merges into [decisions]. Rerun `notes-audit-export run` to apply.

decisions.json holds human judgments, so writes are locked, atomic, and keep
a rolling .bak; an unreadable file is quarantined and the server refuses to
start rather than silently starting empty.
"""
from __future__ import annotations

import fcntl
import html
import json
import os
import shutil
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .model import shape

DECISIONS = Path.home() / ".notes-audit-export/decisions.json"
REVIEW_NOTES = Path.home() / ".notes-audit-export/review-notes.json"   # free-text notes per finding; local only
ACTIONS = {"redact", "exclude", "allowlist", "unsure"}   # unsure keeps the note held (fail closed)


# ------------------------------------------------------------------ decisions store


def load_decisions(path: Path | None = None) -> dict:
    path = path or DECISIONS
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            raise ValueError("not an object")
        return data
    except Exception as e:
        bad = path.with_name(f"{path.name}.corrupt-{int(time.time())}")
        shutil.copy2(path, bad)
        raise RuntimeError(f"{path} is unreadable ({e}); copied to {bad}. Fix or remove it; refusing to start empty.")


def set_decision(key: str, action: str | None, path: Path | None = None) -> dict:
    """Set (or with None, clear) one key in a locked, atomic, backed-up JSON store."""
    path = path or DECISIONS
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path.with_suffix(".lock"), "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        data = load_decisions(path)
        if path.exists():
            shutil.copy2(path, path.with_suffix(".json.bak"))
        if action is None:
            data.pop(key, None)
        else:
            data[key] = action
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1, sort_keys=True))
        os.replace(tmp, path)
        return data


# ------------------------------------------------------------------ data


def _excerpt(text: str, line: int, spans: list[tuple[int, int]], target: tuple[int, int], radius: int = 2) -> str:
    lines = text.splitlines(keepends=True)
    starts = [0]
    for l in lines:
        starts.append(starts[-1] + len(l))
    lo, hi = max(0, line - 1 - radius), min(len(lines), line + radius)
    a, b = starts[lo], starts[hi]
    out, pos = [], a
    for s, e in sorted(x for x in spans if a <= x[0] < b):
        if s < pos:
            continue
        out.append(html.escape(text[pos:s]))
        val = text[s:min(e, b)]
        cls = "cand" if (s, e) == target else "other"
        out.append(f'<mark class="{cls}">{html.escape(shape(val))}</mark>')
        pos = min(e, b)
    out.append(html.escape(text[pos:b]))
    return "".join(out)


def collect(run_dir: Path, show_all: bool) -> list[dict]:
    rows = json.loads((run_dir / "findings.json").read_text())
    by_file: dict[str, list[dict]] = {}
    for r in rows:
        by_file.setdefault(r["file"], []).append(r)
    items = []
    texts: dict[str, str] = {}
    for r in rows:
        if not show_all and not r["action"].startswith("HELD"):
            continue
        p = run_dir / "staged" / r["file"]
        if r["file"] not in texts:
            texts[r["file"]] = p.read_text() if p.exists() else ""
        t = texts[r["file"]]
        spans = [(x["start"], x["end"]) for x in by_file[r["file"]] if "start" in x]
        items.append({"id": r["id"], "note_id": r["note_id"], "file": r["file"], "severity": r["severity"],
                      "kind": r["kind"], "detector": r["detector"], "line": r["line"], "masked": r["masked"],
                      "excerpt": _excerpt(t, r["line"], spans, (r.get("start"), r.get("end"))) if "start" in r else "",
                      "more": _excerpt(t, r["line"], spans, (r.get("start"), r.get("end")), radius=12) if "start" in r else ""})
    # one header per note: keep each note's findings together, in line order
    order = {}
    for it in items:
        order.setdefault(it["note_id"], len(order))
    items.sort(key=lambda it: (order[it["note_id"]], it["line"]))
    return items


# ------------------------------------------------------------------ page

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Held findings · notes-audit-export</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Crect width='16' height='16' rx='3' fill='%231d1c1a'/%3E%3C/svg%3E">
<style>
:root{--bg:#f6f4ef;--ink:#1d1c1a;--mute:#6f6a60;--line:#dcd6ca;--card:#fffdf8;--hi:#9a2b1d;--med:#8a5a00;
--redact:#2d4a6b;--excl:#7a2a2a;--allow:#3d5a2e;--focus:#e9e2d2}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 ui-sans-serif,-apple-system,"Helvetica Neue",sans-serif;overflow-x:clip}
header{position:sticky;top:0;background:var(--bg);border-bottom:1px solid var(--line);padding:16px 24px;display:flex;flex-wrap:wrap;gap:8px 24px;align-items:baseline;z-index:2}
h1{font:600 18px/1.2 ui-serif,Georgia,serif;margin:0}
.meta{color:var(--mute);font-size:13px}
.keys{color:var(--mute);font-size:12px;width:100%}
kbd{font:11px ui-monospace,monospace;border:1px solid var(--line);border-bottom-width:2px;padding:0 4px;border-radius:3px;background:var(--card)}
main{max-width:920px;margin:0 auto;padding:16px 24px 96px}
.note{margin:24px 0 8px;font:600 13px ui-monospace,monospace;color:var(--mute);word-break:break-all}
.f{scroll-margin-top:170px;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:16px;margin:8px 0;display:grid;gap:8px}
.f.cur{background:var(--focus);border-color:#bfb49c}
.top{display:flex;flex-wrap:wrap;gap:4px 16px;align-items:baseline;font-size:13px}
.sev{font-weight:700}.sev.HIGH{color:var(--hi)}.sev.MEDIUM{color:var(--med)}
.det{color:var(--mute);font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}
pre{margin:0;white-space:pre-wrap;word-break:break-word;font:13px/1.55 ui-monospace,monospace;background:#f1ede4;border-radius:4px;padding:8px 12px;max-width:100%;overflow-x:auto}
mark.cand{background:#1d1c1a;color:#f6f4ef;padding:0 3px;border-radius:2px}
mark.other{background:#cfc6b4;color:#1d1c1a;padding:0 3px;border-radius:2px}
.acts{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
button{font:600 13px/1 ui-sans-serif,sans-serif;padding:10px 14px;border-radius:5px;border:1px solid var(--line);background:var(--card);color:var(--ink);cursor:pointer;min-height:40px}
button[data-a=redact].on{background:var(--redact);color:#fff;border-color:var(--redact)}
button[data-a=exclude].on{background:var(--excl);color:#fff;border-color:var(--excl)}
button[data-a=allowlist].on{background:var(--allow);color:#fff;border-color:var(--allow)}
.state{font-size:12px;color:var(--mute)}
textarea{width:100%;min-height:44px;resize:vertical;font:14px/1.45 ui-sans-serif,sans-serif;color:var(--ink);background:#fff;border:1px solid var(--line);border-radius:4px;padding:8px 10px}
textarea:focus{outline:none;border-color:#8c8169;background:#fffef9}
.nstate{font-size:11px;color:var(--mute);min-height:14px}
button[data-a=unsure].on{background:#6f6a60;color:#fff;border-color:#6f6a60}
button.more{font-weight:500;background:none;border:none;color:var(--mute);text-decoration:underline;padding:4px 0;min-height:0}
#submit{background:var(--ink);color:var(--bg);border-color:var(--ink);margin-left:auto}
#submit:disabled{opacity:.5;cursor:wait}
.summary{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:12px 16px;margin:16px 0;font-size:14px}
.summary:empty{display:none}
.toast{position:fixed;bottom:16px;left:50%;transform:translateX(-50%);background:var(--ink);color:var(--bg);padding:8px 14px;border-radius:5px;font-size:13px;opacity:0;transition:opacity .2s}
.toast.show{opacity:1}
@media (max-width:600px){header{position:static}.f{scroll-margin-top:16px}header,main{padding-left:16px;padding-right:16px}button{flex:1 1 30%}}
</style></head><body>
<header><h1>Held findings</h1><span class="meta" id="meta"></span><button id="submit">Submit decisions</button>
<span class="keys"><kbd>↑</kbd><kbd>↓</kbd> move · <kbd>R</kbd> redact span · <kbd>D</kbd> drop whole note · <kbd>A</kbd> allow value ·
<kbd>U</kbd> unsure (stays held) · <kbd>M</kbd> more context · <kbd>⌫</kbd> clear · <kbd>⌘Z</kbd>/<kbd>⇧⌘Z</kbd> undo/redo · values are masked to their shape (A=upper a=lower 9=digit). Then rerun <code>notes-audit-export run</code>.</span></header>
<main><div class="summary" id="summary"></div><div id="list"></div></main><div class="toast" id="toast"></div>
<script>
const ITEMS = __ITEMS__; let DEC = __DECISIONS__; let NOTES = __NOTES__;
const LABEL = {redact:"redact span", exclude:"drop whole note", allowlist:"allow value", unsure:"unsure (stays held)"};
const expanded = new Set();
let cur = 0; const undo = [], redo = [];
const $ = s => document.querySelector(s);
function keyFor(it, a){ return a === "exclude" ? it.note_id : it.id; }
function stateOf(it){ if (DEC[it.note_id] === "exclude") return "exclude"; return DEC[it.id] || null; }
function render(){
  const typed = {}; document.querySelectorAll("textarea[data-n]").forEach(t => typed[t.dataset.n] = t.value);
  const done = ITEMS.filter(stateOf).length;
  $("#meta").textContent = `${done} of ${ITEMS.length} decided · saved to ~/.notes-audit-export/decisions.json`;
  let html = "", last = null;
  ITEMS.forEach((it, i) => {
    if (it.note_id !== last){ html += `<div class="note">${it.note_id.split("/").pop()} · ${it.file}</div>`; last = it.note_id; }
    const st = stateOf(it);
    html += `<section class="f${i===cur?" cur":""}" data-i="${i}">
      <div class="top"><span class="sev ${it.severity}">${it.severity}</span><span>${it.kind}</span>
      <span class="det">${it.detector} · line ${it.line} · ${it.masked} · id ${it.id}</span></div>
      ${it.excerpt ? `<pre>${expanded.has(it.id) ? it.more : it.excerpt}</pre>
      <button class="more" data-more="${it.id}">${expanded.has(it.id) ? "less context" : "more context"}</button>` : ""}
      <div class="acts">${["redact","exclude","allowlist","unsure"].map(a=>`<button data-a="${a}" class="${st===a?"on":""}">${LABEL[a]}</button>`).join("")}
      <span class="state">${st ? "decided: " + LABEL[st] : "undecided"}</span></div>
      <textarea data-n="${it.id}" rows="1" placeholder="Note (optional, stays on this Mac)">${esc(typed[it.id] ?? NOTES[it.id] ?? "")}</textarea>
      <div class="nstate" id="ns-${it.id}"></div></section>`;
  });
  $("#list").innerHTML = html || "<p>Nothing is held. Nothing to review.</p>";
}
async function send(key, action){
  const r = await fetch("/decide", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({key, action})});
  if (!r.ok){ toast("save failed: " + await r.text()); return false; }
  DEC = await r.json(); return true;
}
async function decide(i, a, record=true){
  const it = ITEMS[i]; if (!it) return;
  const prevNote = DEC[it.note_id] ?? null, prevId = DEC[it.id] ?? null;
  const st = stateOf(it);
  const target = st === a ? null : a;            // pressing the active choice clears it
  if (st === "exclude" && a !== "exclude") await send(it.note_id, null);
  if (st && st !== "exclude" && target === "exclude") await send(it.id, null);
  if (!(await send(target === null ? keyFor(it, st || a) : keyFor(it, target), target))) return;
  if (record){ undo.push({i, prevNote, prevId}); redo.length = 0; }
  toast(target ? `${LABEL[target]}` : "cleared"); render();
}
async function restore(e, stack){
  const it = ITEMS[e.i];
  stack.push({i:e.i, prevNote: DEC[it.note_id] ?? null, prevId: DEC[it.id] ?? null});
  await send(it.note_id, e.prevNote === "exclude" ? "exclude" : null);
  await send(it.id, e.prevId); cur = e.i; render();
}
function esc(s){ return s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }
const timers = {};
async function saveNote(id, text){
  const r = await fetch("/note", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({key:id, text})});
  const el = document.getElementById("ns-" + id);
  if (!r.ok){ if (el) el.textContent = "not saved: " + await r.text(); return; }
  NOTES = await r.json(); if (el) el.textContent = text.trim() ? "saved" : "cleared";
}
document.addEventListener("input", e => {
  const t = e.target.closest("textarea[data-n]"); if (!t) return;
  const id = t.dataset.n; document.getElementById("ns-" + id).textContent = "…";
  clearTimeout(timers[id]); timers[id] = setTimeout(() => saveNote(id, t.value), 600);
});
document.addEventListener("focusout", e => {
  const t = e.target.closest("textarea[data-n]"); if (!t) return;
  clearTimeout(timers[t.dataset.n]); if ((NOTES[t.dataset.n] || "") !== t.value.trim()) saveNote(t.dataset.n, t.value);
});
async function submit(){
  const b = $("#submit"); b.disabled = true; b.textContent = "Applying… (~30 s)";
  $("#summary").textContent = "Re-running the audit with your decisions (fast mode, nothing is released)…";
  const r = await fetch("/submit", {method:"POST"});
  b.disabled = false; b.textContent = "Submit decisions";
  if (!r.ok){ $("#summary").textContent = "Submit failed: " + await r.text(); return; }
  const s = await r.json();
  ITEMS.length = 0; s.items.forEach(x => ITEMS.push(x)); cur = 0; expanded.clear();
  const c = s.counts;
  $("#summary").innerHTML = `<b>Applied.</b> ${c.held} note(s) still held (${s.items.length} finding(s): unsure or undecided) · `
    + `${c.excluded} dropped · ${c.release} would be released with redactions applied. Run ${esc(s.run_id)}. `
    + (s.items.length ? "Remaining findings are listed below." : "Nothing is left to decide.");
  render(); window.scrollTo(0, 0);
}
function toast(m){ const t=$("#toast"); t.textContent=m; t.classList.add("show"); clearTimeout(t._h); t._h=setTimeout(()=>t.classList.remove("show"),1200); }
function move(d){ cur = Math.max(0, Math.min(ITEMS.length-1, cur+d)); render(); document.querySelector(`[data-i="${cur}"]`)?.scrollIntoView({block:"nearest"}); }
document.addEventListener("click", e => {
  const b = e.target.closest("button[data-a]"); const sec = e.target.closest("section.f");
  if (sec) cur = +sec.dataset.i;
  if (e.target.closest("textarea")) return;
  const m = e.target.closest("button[data-more]");
  if (m){ expanded.has(m.dataset.more) ? expanded.delete(m.dataset.more) : expanded.add(m.dataset.more); render(); return; }
  if (e.target.closest("#submit")){ submit(); return; }
  if (b) decide(cur, b.dataset.a); else if (sec) render();
});
document.addEventListener("keydown", e => {
  if (e.target.matches("input,textarea,[contenteditable]")){ if (e.key === "Escape") e.target.blur(); return; }
  const k = e.key.toLowerCase();
  if ((e.metaKey||e.ctrlKey) && k === "z"){ e.preventDefault(); const s = e.shiftKey ? redo : undo, o = e.shiftKey ? undo : redo; const x = s.pop(); if (x) restore(x, o); return; }
  if (e.metaKey||e.ctrlKey||e.altKey) return;
  if (k === "arrowdown" || k === "j"){ e.preventDefault(); move(1); }
  else if (k === "arrowup" || k === "k"){ e.preventDefault(); move(-1); }
  else if (k === "r") decide(cur, "redact");
  else if (k === "d") decide(cur, "exclude");
  else if (k === "a") decide(cur, "allowlist");
  else if (k === "u") decide(cur, "unsure");
  else if (k === "m"){ const id = ITEMS[cur]?.id; if (id){ expanded.has(id) ? expanded.delete(id) : expanded.add(id); render(); } }
  else if (k === "backspace" || k === "delete"){ const st = stateOf(ITEMS[cur]); if (st) decide(cur, st); }
  else if (k === "escape"){ document.activeElement?.blur(); }
});
render();
</script></body></html>"""


def tailnet() -> tuple[str, list[str]] | None:
    """(this Mac's Tailscale IPv4, its host names) or None if Tailscale is not running."""
    import subprocess
    for exe in ("tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"):
        try:
            res = subprocess.run([exe, "status", "--json"], capture_output=True, text=True, timeout=10)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        if res.returncode == 0:
            d = json.loads(res.stdout)
            if d.get("BackendState") != "Running":
                return None
            s = d["Self"]
            ip = next(a for a in s["TailscaleIPs"] if "." in a)
            fq = s["DNSName"].rstrip(".")
            return ip, [ip, fq, fq.split(".")[0]]
    return None


def serve(run_dir: Path, show_all: bool = False, open_browser: bool = True, port: int = 0,
          tailscale: bool = False) -> None:
    state = {"run_dir": run_dir, "items": collect(run_dir, show_all)}
    decisions = load_decisions()
    bind, allowed_hosts = "127.0.0.1", {"127.0.0.1", "localhost"}
    if tailscale:
        ts = tailnet()
        if not ts:
            raise SystemExit("Tailscale is not running; cannot serve on the tailnet")
        # bind to the tailnet address only: reachable from your tailnet devices, not the LAN
        bind, names = ts
        allowed_hosts = set(names)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.headers.get("Host", "").split(":")[0] not in allowed_hosts:
                self.send_error(403)
                return
            if self.path != "/":
                self.send_error(404)
                return
            body = (PAGE.replace("__ITEMS__", json.dumps(state["items"]).replace("</", "<\\/"))
                        .replace("__DECISIONS__", json.dumps(load_decisions()))
                        .replace("__NOTES__", json.dumps(load_decisions(REVIEW_NOTES)).replace("</", "<\\/"))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path not in ("/decide", "/note", "/submit") or self.headers.get("Host", "").split(":")[0] not in allowed_hosts:
                self.send_error(403)
                return
            if self.path == "/submit":
                return self._submit()
            try:
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                key = str(req["key"])
                if self.path == "/note":
                    text = str(req.get("text") or "").strip()
                    if len(text) > 4000:
                        raise ValueError("note too long (max 4000 chars)")
                    data = set_decision(key, text or None, REVIEW_NOTES)
                else:
                    action = req.get("action")
                    if action is not None and action not in ACTIONS:
                        raise ValueError(f"bad action {action!r}")
                    data = set_decision(key, action)
            except Exception as e:
                self.send_error(400, str(e))
                return
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    def _submit(self):
        """Re-run the audit (fast, audit-only: nothing is released) so decisions take effect,
        then point the page at the new run's remaining held findings."""
        import subprocess
        import sys
        res = subprocess.run([sys.executable, "-m", "notes_audit_export", "--json", "run", "--mode", "audit-only", "--fast"],
                             capture_output=True, text=True, timeout=900)
        try:
            out = json.loads(res.stdout.strip().splitlines()[-1])
        except Exception:
            self.send_error(500, f"audit run failed: {res.stderr.strip()[-300:]}")
            return
        state["run_dir"] = Path(out["quarantine_dir"])
        state["items"] = collect(state["run_dir"], show_all)
        body = json.dumps({"run_id": out["run_id"], "counts": out["counts"], "items": state["items"]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    H._submit = _submit
    srv = ThreadingHTTPServer((bind, port), H)
    host = sorted(allowed_hosts, key=len)[-1] if tailscale else "127.0.0.1"
    url = f"http://{host}:{srv.server_address[1]}/"
    print(f"review: {len(state['items'])} finding(s) from {run_dir.name} at {url}  (Ctrl-C to stop)", flush=True)
    if decisions:
        print(f"review: {len(decisions)} existing decision(s) loaded from {DECISIONS}", flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
