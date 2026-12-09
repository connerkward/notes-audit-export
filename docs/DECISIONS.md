# Decisions

ADR log: curated forks in the road, newest last. Each entry: decision, why, what it costs.

## 2026-12-09 · Bodies from a NoteStore.sqlite snapshot, flags from two sources
Notes scripting read bodies at ~0.75 s/note (~38 min, Notes pinned at 100% CPU); a bulk read timed out. A read-only snapshot + protobuf decode takes ~1.5 s. Exclusion (locked, shared, Recently Deleted) requires BOTH scripting and the store to clear a note; the store alone missed 2 shared notes. Cost: Full Disk Access for whatever launches the tool.

## 2026-12-09 · A HIGH finding holds its note, not the whole run
The spec's "export cannot complete with an unresolved HIGH" was read as: the note stays in quarantine and the rest releases. Nothing secret leaves either way; a corpus-wide block would make the first real run depend on reviewing dozens of notes. Decisions are made in `review` and applied on the next run.

## 2026-12-09 · Off-the-shelf engines over hand-rolled rules (Conner, Q3 A+B)
Betterleaks (gitleaks' successor) replaced gitleaks; Entire's `redact` package runs through a pinned Go wrapper instead of re-implementing its nine passes. Entire does not say which pass fired, so its spans are always redacted but MEDIUM (do not hold notes); typed Betterleaks / detect-secrets / structural hits are HIGH. Unreconcilable Entire output holds the whole note. Own rules remain only for prose-specific cases (seed phrases, prose passwords, codes, cards, bank numbers).

## 2026-12-09 · Adjudicator sees the candidate value (Conner, Q2 B)
Masked shapes cost ~10 extra false flags per 90 benign notes with no catch gain (bench). The value goes only to a loopback LM Studio model on this Mac. The adjudicator can only dismiss MEDIUM heuristic/GLiNER findings; HIGH and scanner-pack findings never reach it.
