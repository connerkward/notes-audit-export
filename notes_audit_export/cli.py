"""notes-audit-export: audit and export Apple Notes with a fail-closed secrets gate."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import attachments, config, pipeline
from .extract import ExtractError
from .notestore import StoreAccessError
from .scan import ScannerError, scan_tree


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="notes-audit-export", description=__doc__)
    ap.add_argument("--config", type=Path, help="policy file (default ~/.notes-audit-export/notes-export.toml)")
    ap.add_argument("--quarantine", type=Path, help="override paths.quarantine")
    ap.add_argument("--release", type=Path, help="override paths.release")
    ap.add_argument("--json", action="store_true", help="print the result as JSON")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("inventory", help="dry run: counts, folders, sizes, ids; no bodies")
    att = sub.add_parser("attachments", aliases=["attachment-inventory"],
                         help="read-only attachment metadata inventory (no bodies or files exported)")
    att.add_argument("--out", type=Path, help="output JSON path (default ~/.rich-notes-bridge/outbox/attachment-inventory-<date>.json)")
    att.add_argument("--no-write", action="store_true", help="do not write the output JSON file")
    r = sub.add_parser("run", help="stage, audit, and (unless audit-only) release")
    r.add_argument("--mode", choices=["audit-only", "export-clean", "export-raw"], default="export-clean")
    r.add_argument("--resolve-high", choices=["redact", "exclude"],
                   help="bulk decision for every undecided HIGH finding (logged)")
    r.add_argument("--confirm-raw", default="", help=f'required for export-raw: "{pipeline.RAW_CONFIRM}"')
    r.add_argument("--reuse-model", metavar="RUN_ID",
                   help="skip the model layer but re-apply its results from an earlier run (unchanged notes only)")
    r.add_argument("--fast", "--no-model", dest="no_model", action="store_true",
                   help="skip the local-model layer: ~25 s instead of ~30 min (logged; use for quick checks)")
    r.add_argument("--attachments", action="store_true",
                   help="also read text and QR codes in images and PDFs, on this machine, and audit them with their note")
    r.add_argument("--encrypt-to", metavar="AGE1...", help="release only <run-id>.tar.age for this age public key")
    v = sub.add_parser("review", help="local page to decide held findings (127.0.0.1 only)")
    v.add_argument("--run", help="run id (default: latest audited run in quarantine)")
    v.add_argument("--all", action="store_true", help="show every finding, not only held ones")
    v.add_argument("--no-open", action="store_true", help="don't open a browser")
    v.add_argument("--port", type=int, default=0)
    v.add_argument("--tailscale", action="store_true",
                   help="serve on this Mac's Tailscale address only (reachable from your tailnet, not the LAN)")
    s = sub.add_parser("scan", help="run the full scanner stack over any directory")
    s.add_argument("dir", type=Path)
    a = ap.parse_args(argv)

    cfg = config.load(a.config)
    if a.quarantine:
        cfg["paths"]["quarantine"] = a.quarantine.expanduser()
    if a.release:
        cfg["paths"]["release"] = a.release.expanduser()
    if getattr(a, "encrypt_to", None):
        cfg["output"]["encrypt_to"] = a.encrypt_to
    if a.cmd == "run" and a.attachments:
        cfg["attachments"]["text"] = True

    try:
        if a.cmd == "review":
            from .review import serve
            q = cfg["paths"]["quarantine"]
            runs = sorted(p for p in q.glob("*/findings.json")) if not a.run else [q / a.run / "findings.json"]
            if not runs or not runs[-1].exists():
                print(f"no audited run with findings.json under {q}", file=sys.stderr)
                return 1
            serve(runs[-1].parent, show_all=a.all, open_browser=not a.no_open, port=a.port, tailscale=a.tailscale)
            return 0
        if a.cmd in ("attachments", "attachment-inventory"):
            inv, written = attachments.run_inventory(cfg, out_path=a.out, write_out=not a.no_write)
            if a.json:
                out_payload = dict(inv)
                if written is not None:
                    out_payload["output_path"] = str(written)
                print(json.dumps(out_payload, indent=2, ensure_ascii=False))
            else:
                print(attachments.format_summary(inv))
                if written is not None:
                    print(f"\nWritten to: {written}")
            return 0
        if a.cmd == "scan":
            fs = scan_tree(a.dir, cfg)
            for f in fs:
                print(f"{f.severity:6} {f.kind:22} {f.detector:40} {f.file}:{f.line} {f.masked}")
            print(f"{len(fs)} finding(s)", file=sys.stderr)
            return 1 if fs else 0
        mode = "inventory" if a.cmd == "inventory" else a.mode
        res = pipeline.run(cfg, mode, resolve_high=getattr(a, "resolve_high", None),
                           raw_confirm=getattr(a, "confirm_raw", ""),
                           model_layer=False if (getattr(a, "no_model", False) or getattr(a, "reuse_model", None)) else None,
                           reuse_model=getattr(a, "reuse_model", None))
    except ScannerError as e:
        print(f"ABORT (scanner): {e}", file=sys.stderr)
        return 3
    except ExtractError as e:
        print(f"ABORT (attachments or archive): {e}", file=sys.stderr)
        return 5
    except StoreAccessError as e:
        print(f"ABORT (notes store): {e}", file=sys.stderr)
        return 4

    out = {"run_id": res.run_id, "mode": res.mode, "status": res.status, "counts": res.counts,
           "quarantine_dir": str(res.quarantine_dir), "release_dir": str(res.release_dir) if res.release_dir else None,
           "message": res.message, "notice": res.notice}
    if a.json:
        print(json.dumps(out))
    else:
        for k, v in out.items():
            print(f"{k:15} {v}")
        if res.status == "inventory":
            print(f"{'manifest':15} {res.quarantine_dir / 'manifest.json'}")
    return {"inventory": 0, "audited": 0, "released": 0, "blocked": 2}.get(res.status, 1)


if __name__ == "__main__":
    sys.exit(main())
