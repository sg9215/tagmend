# Threat model

## What tagmend assumes about its inputs

An XML document handed to an agent is **untrusted data**: it may be a
model output cut mid-tag, a partial download, a corrupt DOCX part, or
a crafted attack file. The engine is written so that the worst a
file can do is... nothing at all: the file is read once as text,
scanned deterministically, and — only with consent — a *new* file is
written next to it.

## Surfaces and mitigations

| threat | mitigation |
|---|---|
| billion laughs / entity expansion bombs (XEE) | expansion lengths are **computed by arithmetic** over the declaration graph with memoization and cycle detection; nothing is ever expanded; over 1 MiB computed or any cycle -> REFUSE (XM-028), repair blocked |
| XXE — external entities (`<!ENTITY x SYSTEM ...>`) | flagged (XM-029), never resolved, never fetched; the engine has no network code at all (import-whitelisted and test-pinned) |
| prompt injection inside comments/CDATA/PIs | instruction-shaped text is flagged as data (XM-030); it is provably inert — structural verdicts are identical with and without the payload (test-pinned) |
| credential leakage into reports/plans/receipts | credential-shaped values are masked `***MASKED***` in every surface; evidence snippets mask **before** width-truncation so a windowed credential still masks; a CLEAN document quotes no content at all |
| arbitrary code execution | no `eval`/`exec`/`exec`-like calls, no subprocess, no dynamic imports; the import set is whitelisted and test-pinned to nine stdlib modules |
| resource exhaustion | fail-closed budgets: 2 MiB input, 100k lines, 16 KiB per line, depth 128, 200k-event scan cost; over budget -> REFUSE (exit 2), never a hang (adversarial termination corpus test-pinned) |
| destructive writes | audit is read-only (hash-proven in tests); repair writes a **new** path only, atomically, behind the `--yes` consent gate, and refuses both the original path and any existing file |
| NUL / undecodable bytes | REFUSE before scanning (fail closed) |
| malformed entity refs used as smuggling | references are carried as tokens, never followed; malformed ones are escaped in repair |

## What repair deliberately does NOT do

- **No wrapping of multiple roots** (XM-011): inventing a new root
  element changes document semantics; flagged for a human.
- **No namespace URI invention** (XM-026): the correct URI is
  unknowable from the file; flagged.
- **No attribute value invention** (XM-022 bare names like `flag`):
  a fabricated `flag=""` would be a lie; flagged.
- **No DTD rewriting**: external entity declarations are flagged, not
  stripped — stripping them would make their references undeclared
  and would silently alter the document. The recommendation (use a
  parser with external entities disabled) is stated, not forced.
- **Nothing is "fixed" silently**: every inserted, edited or dropped
  character is cited by code and label in the receipt; fabricated
  closers are called FABRICATED.

## Honest limitations

- Names are matched with an ASCII-shaped grammar
  (`[A-Za-z_:][A-Za-z0-9._:-]*`); non-ASCII element names in exotic
  scripts are treated as text and flagged, not parsed.
- Only UTF-8/ASCII input is accepted; other encodings (UTF-16, Latin-1
  with declared encoding) REFUSE at decode time.
- `--` inside comments and a literal `]]>` inside CDATA are legal-ish
  spec corners tagmend does not police; the scanner terminates at the
  first `]]>`.
- Attribute values containing control characters are not separately
  scanned for XM-018 (text nodes are).
- The entity declaration parser is a regex over the internal subset;
  exotic parameter-entity macro constructs may parse as nothing (and
  are then simply absent from the arithmetic — conservative direction:
  under-detection of bombs is possible only for DTD macro play that
  itself requires a full DTD engine to expand).
- Determinism note: reports quote the input's basename; replaying the
  committed examples under a different filename changes the header
  line only.

## Who verifies this

The threat model is not a claim — it is pinned by tests: 165 unit,
both-directions, adversarial, CLI, fidelity, masking, injection
inertness, entity-bomb, fail-closed budget, read-only hash, determinism
and regression tests, all offline and stdlib-only, re-run on every
push by CI (Python 3.10-3.13).
