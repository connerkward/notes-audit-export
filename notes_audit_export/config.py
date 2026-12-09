from __future__ import annotations

import tomllib
from pathlib import Path

DEFAULTS_FILE = Path(__file__).resolve().parent / "notes-export.toml"
USER_FILE = Path.home() / ".notes-audit-export/notes-export.toml"


def _merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def load(path: Path | None = None) -> dict:
    cfg = tomllib.loads(DEFAULTS_FILE.read_text())
    user = path or USER_FILE
    if user.exists():
        cfg = _merge(cfg, tomllib.loads(user.read_text()))
        cfg["_source"] = str(user)
    else:
        cfg["_source"] = str(DEFAULTS_FILE)
    # decisions made in the review page (notes-audit-export review) override/extend [decisions]
    from .review import load_decisions
    cfg.setdefault("decisions", {}).update(load_decisions(user.parent / "decisions.json"))
    for k in ("quarantine", "release", "log"):
        cfg["paths"][k] = Path(cfg["paths"][k]).expanduser()
    return cfg
