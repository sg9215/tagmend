<p align="center"><img src="assets/banner.png" alt="tagmend" width="880"></p>

# tagmend

[![CI](https://github.com/sg9215/tagmend/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/tagmend/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![Dependencies](https://img.shields.io/badge/dependencies-0-success)
![Finding codes](https://img.shields.io/badge/finding%20codes-30-informational)
![Tests](https://img.shields.io/badge/tests-165-brightgreen)

**Repair broken XML with evidence, consent, and a fidelity receipt.**

Agents meet broken XML constantly: model output cut off mid-tag by a
token limit, a partial download, a config edited by hand, a corrupt
DOCX part. Parsers just say *not well-formed* and stop. `xmllint
--recover` keeps what it can and silently drops the rest — no audit
trail, no consent, no accounting of what it invented. JSON has
[jsonrepair](https://www.npmjs.com/package/jsonrepair) (and
json-medic for the agent world); CSV has csv-rewind; YAML has
yamlproof. XML had nothing evidence-first — until now.

```console
$ python3 tagmend.py audit truncated-rss.xml
- verdict: **BROKEN** (6 findings: 5 high, 1 med)
| XM-015 | 5:96 | med | `stories & rec`  | bare '&' in text (must be &amp;)
| XM-002 | 6:5  | high | `<item>`         | element `<item>` never closed
| XM-006 | 7:13 | high | `<title>He`      | start-tag cut off by end of input

$ python3 tagmend.py repair truncated-rss.xml --yes
- before: BROKEN (6 findings) -> after: CLEAN (0 findings)
- kept verbatim: 340 / 341 chars (99.7%)
- fabricated (inserted): 35 chars - NOT present in the original
```

## The problem

- LLM outputs get cut mid-tag by token limits — the XML is *almost*
  well-formed and nobody will say what is missing.
- Partial downloads and crashed writers leave unclosed elements,
  unterminated CDATA, cut-off start-tags.
- `xmllint --recover` truncates at the first error and tells you
  nothing about what it kept, dropped, or invented; real-world
  recovery guides amount to hand-written blog posts.
- A blind "close all the tags" script would fabricate structure with
  no receipts — dangerous when the file flows into parsers, templates,
  or another agent.

## What makes tagmend different

1. **Evidence-first audit** — a 30-code taxonomy (XM-001..XM-030) with
   line:column, the exact (masked) snippet, severity, and whether a
   mechanical repair exists. Deterministic, byte-identical reports.
2. **Consent-gated repair into a NEW file** — the original is never
   written; nothing happens without `--yes`; the output path refuses
   to be the original or an existing file.
3. **Cut-point-aware truncation recovery** — a start-tag cut inside
   a quoted value is completed with `"/>`; after `=` with `""/>`;
   after a bare name with `=""/>`; element closers are fabricated in
   reverse nesting order, with CDATA/comment/PI closers landing
   before them.
4. **Per-character fidelity accounting** — kept / repaired / dropped
   / fabricated, with the identity `orig = kept + repaired + dropped`
   asserted in tests. Fabricated closers are *labeled* FABRICATED.
5. **Entity bombs by arithmetic, never expansion** — billion-laughs
   chains are detected by computing expansion *lengths* over the
   declaration graph (memoized, cycle-detected); nothing is ever
   expanded or fetched; external entities are flagged and never
   resolved. The engine has no network code at all.
6. **Untrusted-data discipline** — instruction-shaped text in
   comments/CDATA/PIs is flagged as data and provably cannot change
   verdicts; credential-shaped values are masked in every surface,
   including windowed evidence snippets.

## Architecture

```
input ──► tolerant tokenizer (never errors, EOF-tolerant)
            │ events: start/close/cdata/comment/pi/doctype/eref/text/...
            ▼
       structural analyzer (element stack, namespace scopes, root rules)
            │ findings XM-001..030 + repair ops
            ▼
       plan (INSERT/EDIT/DROP, sorted, non-overlapping, each cites a code)
            │  --yes only
            ▼
       apply ──► NEW .mended.xml ──► re-audit ──► receipt (before/after,
                                              ops table, fidelity identity)
```

Single file `tagmend.py`, stdlib only (`argparse, bisect, hashlib,
json, os, re, sys, tempfile, dataclasses`), Python 3.10+, no network,
no subprocess, no eval/exec (import-whitelisted and test-pinned).<!-- foundry:ignore -->

## Installation

```bash
git clone https://github.com/sg9215/tagmend.git
cd tagmend
python3 tagmend.py --version     # sanity check
```

No dependencies, no build step, no configuration, no network calls.

## Usage

```bash
# audit: evidence-cited report (exit 0/1/2 = CLEAN/findings/REFUSE)
python3 tagmend.py audit broken.xml -o report.md --report-json report.json

# repair plan (no --yes): every op cites its finding code; exit 3
python3 tagmend.py repair broken.xml

# consent: write FILE.mended.xml + the fidelity receipt
python3 tagmend.py repair broken.xml --yes

# the taxonomy
python3 tagmend.py codes
```

Repair withholds judgment honestly: multiple roots, undeclared
namespace prefixes and bare attributes are flagged, never invented —
the receipt lists them as *residual findings (need a human)*.

## Configuration

There is none. Budgets are fixed and fail-closed: 2 MiB input, 100k
lines, 16 KiB per line, depth 128, computed entity expansion limit
1 MiB. Over any of them, the run REFUSEs (exit 2) instead of
guessing.

## Security model

See `references/threat-model.md` for the full table. Highlights:

- Entity-expansion bombs (billion laughs) are REFUSEd by computed
  arithmetic — lengths are added, never expanded; cycles are bombs.
- External entities (`SYSTEM`/`PUBLIC`) are flagged, never resolved;
  there is no network code to resolve them with.
- Injection-shaped text inside comments/CDATA/PIs is flagged as data
  (XM-030) and provably inert — verdicts are identical with and
  without the payload (test-pinned).
- Credentials are masked `***MASKED***` in reports, plans, receipts and
  JSON; evidence masks *before* windowing.
- Audit is read-only (hash-proven); repair writes only a new path,
  atomically, behind `--yes`.
- No secrets are hardcoded; the secret-detection regexes in the
  source are patterns, not values.

## Testing

```bash
cd tests && python3 -m unittest discover -v   # 165 tests
bash examples/make-examples.sh               # byte-replay the examples
```

Coverage: both directions for every finding code; tokenizer shapes;
repair plan math per cut point; fidelity identities for mixed op sets;
masking in every surface; injection inertness; entity bombs and
cycles; fail-closed budgets (size/lines/depth/NUL/UTF-8); read-only
hash proofs; determinism; adversarial termination corpus; one
regression test per bug found while building.

CI runs the suite on Python 3.10-3.13, byte-replays the committed
example reports twice (determinism proof), re-audits the mended
fixtures, and greps every committed artifact for unmasked credential
text.

## Known limitations

- ASCII-shaped element/attribute names; exotic-script names are
  flagged as text rather than parsed.
- UTF-8/ASCII input only; other encodings REFUSE at decode time.
- Multiple roots, undeclared prefixes and bare attributes are flagged,
  not auto-repaired — inventing structure is out of scope by design.
- Exotic DTD parameter-entity macro play is beyond the declaration
  regex; bombs built only with such macros may under-detect
  (conservative direction documented in the threat model).
- `--` in comments and literal `]]>` inside CDATA are not policed.

## License

MIT — see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports go to the
contact in [SECURITY.md](SECURITY.md) — please do not open issues for
suspected vulnerabilities.
