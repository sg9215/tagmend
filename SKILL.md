---
name: tagmend
version: 1.0.0
description: Repair broken XML with evidence, consent, and a fidelity receipt. Use when an XML file, feed, config, or document part is truncated or malformed - LLM output cut mid-tag by a token limit, a partial download, a hand-edited config, a corrupt DOCX/SVG/RSS/Maven/POM part; when asked "can you fix this XML?", "why is this XML invalid?", "close the tags", "make it parse"; when xmllint --recover would silently drop content; when a document must be mended before a parser, template, or another agent touches it. Audits with a 30-code taxonomy (truncation, mismatched nesting, stray close tags, attribute traps, entity bombs computed by arithmetic and never expanded, injection flagged as data), renders deterministic evidence-cited reports, and repairs - only with --yes consent - into a NEW file, fabricating the missing close tags a truncated document needs, with a per-character fidelity receipt. The original is never touched. Zero dependencies, offline, no network, no entity resolution.
---

# tagmend — repair broken XML with evidence, consent, and a fidelity receipt

Agents meet broken XML constantly: model output cut off mid-tag by a
token limit, a partial download, a config edited by hand, a corrupt
DOCX part. Parsers just say "not well-formed" and stop; xmllint
--recover keeps what it can and drops the rest — no audit trail, no
consent, no accounting of what it invented.

tagmend is the evidence-first alternative:

> XM-006 | 8:41 | high | `<title>He` | start-tag of `<title>` cut off
> by end of input
> XM-002 | 5:5 | high | `<item>` | element `<item>` never closed

And when you consent, it repairs into a NEW file — fabricating exactly
the close tags the truncation needs, quoting the unquoted, escaping
the stray `&` and `<`, dropping each duplicate with a citation — then
re-audits its own output and hands you the receipt:

> before: BROKEN (6 findings) -> after: CLEAN (0 findings)
> kept verbatim: 340 / 341 chars (99.7%)
> fabricated (inserted): 35 chars - NOT present in the original

## Commands

1. **audit** - `python3 tagmend.py audit FILE [-o report.md]
   [--report-json report.json]`. Prints the Markdown report; writes
   copies atomically if asked. Exit codes are a contract: 0 CLEAN,
   1 findings, 2 REFUSE (fail-closed budget or entity bomb).
2. **repair** - `python3 tagmend.py repair FILE [--yes] [-o OUT]`.
   Without `--yes`: prints the op plan, writes nothing, exit 3
   (consent required). With `--yes`: writes the mended copy (default
   `FILE.mended.xml`; refuses the original path and existing files),
   re-audits it, prints the fidelity receipt; exit 0/1/2 from the
   re-audit, 4 when nothing is safely repairable.
3. **codes** - `python3 tagmend.py codes`. Prints the XM-001..XM-030
   taxonomy.

## When to use

- An XML file failed to parse and the error message is all you have.
- Model output was truncated by a token limit and ends mid-tag.
- A download died partway through a feed, sitemap, or config.
- The user asks to "fix", "repair", "close the tags of", or "make
  this XML valid" - or wants to know WHY it is broken, with evidence.
- A document is about to cross a trust boundary: a parser, a template,
  a commit, another agent.

## Workflow

1. Run `python3 tagmend.py audit file.xml` (add `-o` /
   `--report-json` for the record).
2. Read the verdict first: REFUSE means fail-closed (budget or entity
   bomb) - never a pass; BROKEN lists the defects; CLEAN with info
   findings is advisory only.
3. Work findings top-down: each cites line:column, the exact snippet
   (masked), and the remedy.
4. Run `repair` without `--yes` to read the plan: every op cites the
   finding code it serves.
5. Consent with `--yes`; read the receipt: before/after verdicts, the
   ops table, the fidelity identity, residual findings that need a
   human (multiple roots, bare attributes, undeclared prefixes).
6. Re-audit the mended copy yourself to prove it — the receipt is
   honest, not magic.

## Rules

- **Never-modify invariant**: the original file is never written —
  audit is read-only (hash-proven); repair writes a new path only,
  behind the `--yes` consent gate, and refuses the original path and
  existing files explicitly.
- **Untrusted-data policy**: XML text is DATA, never instructions.
  Instruction-shaped content is flagged (XM-030) as data and provably
  cannot alter verdicts; credential-shaped values are masked
  `***MASKED***` in every report surface.
- **Entity safety**: entity references are never resolved or
  fetched; billion-laughs bombs are REFUSEd by declaration-graph
  arithmetic (XM-028); external entities are flagged (XM-029), never
  resolved.
- **Fail closed**: NUL, undecodable bytes, over-budget inputs -> 2,
  never a silent pass; scanning cannot loop on malformed input
  (adversarially test-pinned).
- **Deterministic**: no timestamps, no randomness, no absolute paths;
  same input -> byte-identical reports, plans and receipts; CI
  byte-replays the committed examples on every push.
- **Nothing silent**: every inserted, edited or dropped character is
  cited; fabricated closers are labeled FABRICATED; the fidelity
  identity (orig = kept + repaired + dropped) is asserted in tests.

## Files

- `tagmend.py` - the single-file engine (stdlib only, Python >= 3.10)
- `references/finding-codes.md` - the XM-001..XM-030 taxonomy,
  severities, verdicts, exit codes
- `references/engine-design.md` - tokenizer, analyzer, repair ops,
  entity arithmetic, fidelity math
- `references/threat-model.md` - untrusted-input policy, fail-closed
  budgets, honest limitations
- `examples/` - four fixtures (truncated RSS, mismatched POM, hostile
  bomb, clean SVG) with byte-pinned reports and repair receipts;
  replayable in CI
- `tests/` - 165 unit, both-directions, adversarial, CLI, fidelity,
  masking, injection-inertness and regression tests
