# Finding codes — XM-001 .. XM-030

Every finding carries a code, a severity, a `line:column` position, a
masked evidence snippet, a note, and whether an automatic repair
exists. Verdicts: **CLEAN** (no findings, or info-only), **BROKEN**
(any high/med finding), **REFUSE** (fail-closed). Exit codes are a
contract: 0 CLEAN / 1 findings / 2 REFUSE / 3 consent required /
4 nothing safely repairable.

## A. Truncation family — the headline

| code | name | severity | fires when | repair |
|---|---|---|---|---|
| XM-001 | truncated-document | HIGH | input ends while at least one construct is still open | closes everything still open |
| XM-002 | unclosed-element | HIGH | element opened, never closed | fabricated `</name>` in reverse order at end of input |
| XM-003 | unclosed-cdata | MED | `<![CDATA[` without `]]>` | fabricated `]]>` |
| XM-004 | unclosed-comment | MED | `<!--` without `-->` | fabricated `-->` |
| XM-005 | unclosed-pi | MED | `<?target` without `?>` | fabricated `?>` |
| XM-006 | unterminated-start-tag | HIGH | start-tag cut off by end of input before its `>` | fabricated completion, cut-point aware: inside a quoted value -> `"/>`; after `=` -> `""/>`; after a bare name -> `=""/>`; otherwise `/>` |
| XM-007 | unterminated-declaration | MED | `<!DOCTYPE`/`<!ENTITY` never finished | fabricated `]>` or `>` |

## B. Nesting family

| code | name | severity | fires when | repair |
|---|---|---|---|---|
| XM-008 | mismatched-close-tag | HIGH | close tag names an element that is not open, or is itself cut off | drop the close bytes with a citation |
| XM-009 | stray-close-tag | MED | close tag with no open elements at all | drop with citation |
| XM-010 | improper-nesting | HIGH | close of an outer element while inner elements stay open | fabricate closes for the inners so the outer close matches |
| XM-011 | multiple-roots | HIGH | second root-level element after the first ended | flag only — inventing a wrapper root changes semantics |
| XM-012 | top-level-text | MED | non-whitespace text outside the root element | flag only |
| XM-013 | no-root-element | HIGH | no element anywhere in the document | flag only |
| XM-014 | budget-exceeded | REFUSE | depth > 128, size > 2 MiB, > 100k lines, line > 16 KiB | none — fail closed |

## C. Characters and entities

| code | name | severity | fires when | repair |
|---|---|---|---|---|
| XM-015 | unescaped-ampersand | MED | bare `&` that starts no valid reference (text or attribute value) | `&amp;` |
| XM-016 | stray-open-angle | MED | `<` in text that starts no valid markup (e.g. `5 < 6`, `<3`) | `&lt;` |
| XM-017 | undeclared-entity | MED | `&name;` referenced but never declared (internal or external) | `&amp;name;` keeps the text visible |
| XM-018 | invalid-character | MED | character not legal anywhere in XML 1.0 (control bytes; `&#0;`-style refs) | text chars dropped with citation; refs escaped |
| XM-019 | malformed-entity-ref | MED | `&name` without `;`, `&#xZZ;`, malformed char refs | escape the `&` |

## D. Attributes

| code | name | severity | fires when | repair |
|---|---|---|---|---|
| XM-020 | unquoted-attribute | MED | value without quotes | quote it, escaping `<`, bare `&`, `"` inside |
| XM-021 | duplicate-attribute | MED | same attribute name twice in one start-tag | drop the later occurrence with a citation |
| XM-022 | malformed-attribute | MED | token in a start-tag that is not `name="value"` | flag only — intent unknowable |
| XM-023 | missing-attr-separator | MED | attributes jammed together without whitespace | insert the space |
| XM-024 | angle-in-attribute | HIGH | literal `<` inside an attribute value | `&lt;` |

## E. Prolog, namespaces, DTD surface

| code | name | severity | fires when | repair |
|---|---|---|---|---|
| XM-025 | bad-xml-decl | MED | XML declaration malformed or not at the very start | flag only |
| XM-026 | undeclared-prefix | MED | prefix used with no xmlns in scope (own declarations count) | flag only — the URI cannot be invented |
| XM-027 | dtd-surface | INFO | DOCTYPE / internal subset present | advisory — the entity declaration surface |
| XM-028 | entity-bomb | REFUSE | computed entity expansion exceeds 1 MiB (never expanded) or a self-referential cycle exists | none — fail closed, repair blocked |
| XM-029 | external-entity | HIGH | `<!ENTITY x SYSTEM/PUBLIC ...>` declared | flag only — never resolved, never fetched |
| XM-030 | injection-content | INFO | instruction-shaped text inside comment/CDATA/PI | advisory — flagged as data, never followed |

## Severity semantics

- **REFUSE** — fail-closed: the input is outside the engine's safety
  envelope; nothing is repaired or written.
- **HIGH** — the document is not what it appears to be structurally
  (truncation, mismatched nesting) or carries an XXE surface.
- **MED** — well-formedness defects with a mechanical, minimal repair.
- **INFO** — advisory surfaces (DTD presence, injection-shaped data);
  they never change the verdict away from CLEAN on their own.

## Verdict and exit-code contract

| verdict | meaning | exit |
|---|---|---|
| CLEAN | no findings, or info-only | 0 |
| BROKEN | at least one high/med finding | 1 |
| REFUSE | fail-closed (budget, bomb, NUL, undecodable) | 2 |

`repair` without `--yes` prints the plan and exits **3** (consent
required, nothing written). With `--yes` it writes the mended copy and
returns the re-audit's exit code. If nothing is automatically
repairable it exits **4** without writing. REFUSE-blocked inputs are
never repaired (exit 2).
