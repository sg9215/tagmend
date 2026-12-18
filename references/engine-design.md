# Engine design

tagmend is a single-file, stdlib-only engine with two passes: a
tolerant tokenizer that never errors out, and a structural analyzer
that computes findings plus a repair plan. The repair is applied as
span-based operations on the original text and re-audited, producing a
before/after receipt with a per-character fidelity accounting.

## Pass 1 — the tolerant tokenizer

`tokenize(text)` scans the whole input once and emits a flat list of
events, never raising:

- `xmldecl` / `pi` — `<?...?>`; XML declaration recognized by target
  name `xml`; position checked later (must be offset 0).
- `comment` — `<!--...-->` treated as opaque data; unterminated at
  end of input is recorded, not fatal.
- `cdata` — `<![CDATA[...]]>`; same opacity, same EOF tolerance.
- `doctype` — `<!DOCTYPE ...>` with bracket- and quote-aware scanning
  of the internal subset; the subset text is kept for entity
  arithmetic. `<!ENTITY` declarations inside it are parsed with a
  string regex — **the engine never builds an expansion machinery**.
- `start` — element start-tag with a full attribute parse: quoted
  values (single/double), unquoted values (XM-020), duplicates
  (XM-021), jammed separators (XM-023), malformed tokens (XM-022),
  literal `<` in values (XM-024), bare `&` in values (XM-015), and the
  exact cut point when the tag itself is truncated by end of input
  (XM-006: `quote` / `eq` / `after_name` / none).
- `close` — `</name>`; a cut-off close tag carries `truncated`.
- `eref` — entity references and character references; character
  references are validated against the XML 1.0 character table.
- `bad_amp` / `stray_lt` — the `&` and `<` traps that start no valid
  construct; they are consumed as one-character events so scanning
  always advances (termination is test-pinned against adversarial
  corpora).
- `text` — everything else.

Positions are computed from a precomputed line-start table with
`bisect`, so every finding carries exact `line:column` evidence.

## Pass 2 — the structural analyzer

`analyze(text, events, findings, line_starts)` walks the events with
an element stack and a namespace scope stack:

- start-tags push (unless self-closing); a depth budget of 128 is
  enforced as XM-014/REFUSE.
- a close tag matching the stack top pops; naming a deeper element is
  improper nesting (XM-010) — the inners are auto-closed by fabricated
  closes; naming nothing open is a mismatch (XM-008) — the bytes are
  dropped with a citation; a close with an empty stack is a stray
  (XM-009).
- the element's own `xmlns:p` declarations enter scope *before* its
  prefix is checked, and `xmlns`/`xmlns:` attributes are declarations,
  not prefixed attributes to resolve (XM-026).
- root-level rules: a second root element (XM-011), text outside the
  root (XM-012), no root at all (XM-013).
- entity references are checked against the declared set (internal +
  external) — a declared name is never "undeclared", because the
  engine also never resolves it (XM-017).
- end of input: constructs still open (elements, CDATA, comment, PI,
  declaration, truncated start-tag) drive the truncation family
  (XM-001..XM-007); the repair plan fabricates the closers in the
  right order — non-element construct closers first, then element
  closers in reverse nesting order.

## Entity arithmetic — computed, never performed

`entity_arithmetic(events)` parses the internal subset into internal
values and external names. For every internal entity the engine
computes an **expansion length**: literal characters count as
themselves, and a reference to another declared entity counts as that
entity's computed length — recursively, with memoization and a
visiting set. A self-referential cycle makes the length undefined and
the document a bomb. If any computed expansion exceeds 1 MiB the
document is REFUSE (XM-028). The point: the arithmetic adds lengths
instead of building strings, so a billion-laughs document costs the
same as a healthy one — nothing is ever expanded, resolved or fetched
(external entities are flagged XM-029 and left alone).

## The repair engine

`plan_ops(text)` merges three op sets — structural (analyze), character
level (`bad_amp`/`stray_lt`/undeclared refs/invalid chars) and
attribute level (quote, escape, duplicate drop, separator insert) —
then sorts by offset and verifies non-overlap. Three op kinds exist:

- **INSERT(offset, text)** — fabricated closers, separators, tag
  completions. Labeled FABRICATED in every surface.
- **EDIT(span, text)** — escapes and quoting.
- **DROP(span)** — stray/mismatched close bytes, duplicate attributes,
  illegal characters. Every dropped character is cited by code and
  label in the receipt.

`apply_ops` assembles the mended copy by slicing the original around
the op spans — the original bytes are never rewritten in place. BOM
is stripped for offset math and re-attached to the output; CRLF and
everything else pass through untouched.

## Fidelity accounting

`fidelity(text, ops, out)` partitions the original into **kept**,
**repaired** (spans rewritten) and **dropped** characters, and counts
**fabricated** characters (insertions plus edit growth). The receipt
prints the identity:

```
orig = kept + repaired + dropped
out_len = orig - dropped - repaired + produced + insert_only
```

Both identities are asserted in tests for every op mix, so no
character can silently vanish. The receipt also states plainly that
fabricated characters are **not present in the original**.

## Determinism

No timestamps, no randomness, no absolute paths; findings sort by
position; reports quote only masked evidence. The same input produces
byte-identical reports, plans and receipts — CI re-runs the example
generator twice and diffs the bytes.

## CLI surface

```
python3 tagmend.py audit FILE [-o report.md] [--report-json report.json]
python3 tagmend.py repair FILE [--yes] [-o OUT]
python3 tagmend.py codes
```

Writes are atomic (`tempfile` + `os.replace` in the target
directory). The repair output defaults to `FILE.mended.xml`, refuses
to be the original path, and refuses to overwrite an existing file.
The engine never opens anything except the file named on the command
line, and never performs network or subprocess operations.
