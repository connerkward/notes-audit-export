# notes-audit-export

Exports Apple Notes to a Markdown corpus with a **fail-closed, offline secrets gate**.
Passwords, keys, tokens, seed phrases, TOTP seeds, password-manager exports, card and bank
numbers, PINs and similar are caught and redacted (or the note is held) **before anything
leaves the Mac**. Journals, health, finance, rewards numbers, travel and correspondence pass
through untouched.

It works on its own at the terminal, and it is the engine behind the
[Rich Notes Bridge](https://github.com/connerkward/muse-apple-notes-rich-bridge)
`export_all` op. The bridge only triggers this CLI, so the two never drift apart.

Built from a private design spec in phases. P0 to P2 are built here, with the deterministic
layer on off-the-shelf engines (Betterleaks, Entire's redaction pipeline, detect-secrets). Attachment files are never exported;
their text can be read and audited too (`--attachments`, off by default). Every export says which in a `notice`.

MIT licensed.

## Install

```bash
brew install betterleaks go              # Betterleaks pinned 1.10.1
uv tool install detect-secrets==1.5.0    # pinned 1.5.0
(cd tools/entire-redact && go build)     # Entire's redaction pipeline, pinned entireio/cli v0.13.6
uv tool install -e '.[model,attachments]'   # model: local-model layer; attachments: text in images and PDFs
```

Python 3.11+, stdlib only. Scanner versions are pinned in the config. A missing or different
version aborts the run instead of quietly skipping a layer.

## Use

```bash
notes-audit-export inventory                    # dry run: counts, folders, sizes, ids. No bodies.
notes-audit-export attachments                  # read-only attachment metadata inventory -> outbox JSON
notes-audit-export run --mode audit-only        # full scan, masked report, nothing released
notes-audit-export run                          # export-clean: redact, self-scan, release
notes-audit-export run --fast                   # same, without the model layer (~25 s instead of ~30 min)
notes-audit-export run --reuse-model <run-id>   # skip the model layer, re-apply its results from that run (unchanged notes only)
notes-audit-export run --attachments            # also read text and QR codes in images and PDFs (see Attachments)
notes-audit-export run --encrypt-to age1...     # release only <run-id>.tar.age, for the holder of that key
notes-audit-export review                       # local page to decide held findings (127.0.0.1 only)
notes-audit-export review --tailscale           # same, on this Mac's Tailscale address only (phone; not the LAN)
notes-audit-export scan <dir>                   # run the scanner stack over any directory
```

A full run over ~2,900 notes takes about 25 s. Output goes to `~/NotesExport/<run-id>/`:
`notes/<folder>/p<id>-<title>.md` (YAML front matter: title, folder, account, dates, note id,
source sha256), plus `report.md`, `findings.json`, `manifest.json` and `run.log`.

### The human gate

- **HIGH** findings (credential-shaped) **hold the note** in quarantine; it is not released.
- **MEDIUM** findings (prose passwords, PINs/codes, signed URLs, high-entropy strings,
  security answers) are **redacted** in place as `[REDACTED:#<hash>]` (the type is in the report and the local redaction map), and the note is released.
- The report lists every finding by note, with type, detector, line and a mask (first/last 2
  characters, length, hash). It never shows the value. Decide held findings in
  `notes-audit-export review`: a page on 127.0.0.1 showing each finding with ±2 lines of context,
  the value masked to its shape, one click (or R / D / A) per finding, and ⌘Z to undo. Each finding also has a free-text note field
  (saved to `~/.notes-audit-export/review-notes.json`, local only, never exported). Choices go to
  `~/.notes-audit-export/decisions.json` (locked, atomic writes, rolling `.bak`), and the next `run`
  applies them. Or add a line to `~/.notes-audit-export/notes-export.toml` by hand:

  ```toml
  [decisions]
  "k3v9q2x7ma" = "redact"       # release the note with this span redacted
  "x-coredata://…/ICNote/p123" = "exclude"   # drop a whole note
  ```

  or `"allowlist"`, or add the value hash to `[policy] allowlist`.
- `--resolve-high redact|exclude` applies one decision to every undecided HIGH finding. The
  run log records it.
- `export-raw` skips scanning. It only runs with
  `--confirm-raw "I understand this exports secrets"`, the run log records the override, and the
  bridge cannot trigger it.

## Pipeline

| Step | What | Where |
|---|---|---|
| 0 Inventory | Two independent sources must **both** clear a note: Notes scripting (locked, shared, Recently Deleted) and `NoteStore.sqlite` (password-protected, crypto tag, trash folder, deletion mark, share data on the note or any parent folder). Disagreement means exclusion. | `inventory.py` |
| 1 Stage | Read-only snapshot of `NoteStore.sqlite` → protobuf decode → Markdown (headings, lists, checklists, tables, links, code). Locked notes are never decoded. The snapshot is deleted when the run ends. | `notestore.py` |
| 2 Scan | Off-the-shelf first. **Betterleaks** (gitleaks' successor, by gitleaks' author): typed provider-rule hits, HIGH. **Entire's redaction pipeline** (`entireio/cli/redact` via `tools/entire-redact`): entropy with digest/ID exemptions, provider prefixes, credentialed URIs, JDBC/DSN/ODBC/Oracle connection strings, shell-stdin `secrets put` literals, `DB_PASSWORD=` / bearer values. Always redacted, MEDIUM. **detect-secrets** (`--no-verify`, since its verification step would send candidates to provider APIs). Plus our rules for what is specific to personal notes (`notes_audit_export/scan/structural.py`): seed phrases, prose passwords, PINs and codes, cards, bank numbers, password-manager exports, security answers. | `scan/` |
| 4 Gate | HIGH → held, MEDIUM → redact (configurable), per-finding decisions, allowlist. | `pipeline.gate` |
| 5 Redact | In-place spans. The local `redaction-map.json` (hash, type, location; never values) stays in quarantine. | `pipeline.redact` |
| 6 Verify | The whole finished output (notes, report, findings, manifest, run log) is re-scanned with every layer. Any hit means **nothing is released**. | `pipeline.run` |

There are no network calls anywhere in the pipeline. Quarantine directories are `0700`.

### Why bodies come from SQLite, not AppleScript

Reading bodies through Notes scripting costs about 0.75 s per note (about 38 min for 3,000 notes)
and pins Notes.app at 100% CPU. A bulk read times out. The read-only database snapshot decodes
everything in about 1.5 s. Scripting is still used for the exclusion flags, because it is fast
in bulk and is an independent second opinion.

**Permission:** the process that launches the tool needs Full Disk Access to read
`~/Library/Group Containers/group.com.apple.notes`. Terminal normally has it. A launchd job's
Python normally does not, and the tool then aborts with exit 4 and a clear message.

## Attachments

`run --attachments`, or `[attachments] text = true`. Reads the text and QR codes in image and PDF attachments on this machine
and puts them at the end of their note, before the scan, so the gate, redaction and re-scan cover them.

- **Reader:** Apple's Vision on a Mac (`uv tool install -e '.[attachments]'`); elsewhere `tesseract`, `pdftotext`, `pdftoppm` and
  `zbarimg`. With neither, the run aborts (exit 5).
- **One finding withholds all text of that attachment.** Machine reading can split or garble a secret, and a detector then sees
  only part of it. A label above its value ("Password", next line the value) also counts as a finding there.
- **Never opened:** attachments of excluded or locked notes, and files that are only in iCloud (opening would download them).
  Files it could not read are counted in the notice; their text is simply not in the export.
- **Limit:** a secret misread so badly that no rule knows it can get through as garbled text. That is why it is off by default.

`run --encrypt-to` (or `[output] encrypt_to`) needs the `age` program. The archive is made only after the re-scan is clean, and
uses a public key, so the tool never handles a secret. The quarantine folder still holds the plain staged notes, as always.

## Tests

```bash
python3 -m unittest tests.test_acceptance -v           # canary, benign, locked, self-scan
NOTES_LIVE=1 python3 -m unittest tests.test_acceptance.Live   # real store: locked notes excluded
```

Canary secrets are generated fresh on each run and never committed.

## Local-model layer (P2)

On by default (`[model]` in the config). Needs `uv tool install -e '.[model]'`, the GLiNER weights
(`hf download knowledgator/gliner-pii-base-v1.0 --include 'onnx/model_quint8.onnx' '*.json' spm.model`),
and LM Studio serving the adjudicator on `127.0.0.1:1234`. `run --no-model` skips the layer, and the
run log records the skip.

- **GLiNER-PII** (int8 ONNX, offline) tags credential-class spans in every note with our labels
  (password, PIN, recovery code, bank account, …). Its hits are MEDIUM, so they get redacted.
  It runs in `gliner_workers` processes (0 = auto), which gives the same spans as one process,
  faster ([`2026-12-14-gliner-speed.md`](docs/experiments/2026-12-14-gliner-speed.md): CoreML,
  batching and the fp16 export were tried and rejected).
- **Cue-gated sweep:** chunks containing words like wifi, code, backup, lockbox or maiden, or a
  security-question topic (first pet, first car, best friend, favourite teacher, parents met, …),
  go to the LLM, which names secret values. A value is used only if it appears verbatim in the chunk.
- **Adjudicator:** rules on MEDIUM hits from the heuristic rules and GLiNER, and can **only
  dismiss** them. HIGH findings and Betterleaks, Entire and detect-secrets hits are never sent to
  it. It sees ±2 lines of context including the candidate value (Conner's call, 2026-12-09: on the
  benchmark this cut false flags from 15 to 5 per 90 at the same catch rate; the value never leaves
  the Mac). `judge_masked = true` hides the value and shows only its character shape (`Aaaa…-99`).
  Security-answer candidates get their own judge prompt (a plain name can be one; the general prompt
  says names are not secrets).
- The endpoint must be loopback, or the run aborts.

Benchmark: `bench/model_bench.py`. The results and the choice of model are in
[`docs/experiments/2026-12-09-model-layer.md`](docs/experiments/2026-12-09-model-layer.md);
security-question answers with and without cue words in
[`docs/experiments/2026-12-14-security-answers.md`](docs/experiments/2026-12-14-security-answers.md).

## Not built yet (spec P3)

- OCR/QR of image and PDF attachments. Attachments currently export as `[attachment: name]`.
- Encrypted-archive output option.

## Credits

The protobuf parser and schemas are vendored from
[dunhamsteve/notesutils](https://github.com/dunhamsteve/notesutils) (public domain).
The BIP39 English wordlist is from [bitcoin/bips](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt).
