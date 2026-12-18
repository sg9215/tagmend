# Changelog

## [1.0.0] - 2026-12-19

Initial release.

- 30-code finding taxonomy XM-001..XM-030 across six families:
  truncation, nesting, characters/entities, attributes, prolog/DTD
  surface, and security-relevant data findings.
- Tolerant, EOF-friendly tokenizer: elements, attributes (quoted,
  unquoted, jammed, duplicated, malformed), CDATA, comments, PIs,
  DOCTYPE with internal subset, entity and character references,
  text.
- Structural analyzer: element stack, namespace scopes (own
  declarations count), root-level rules, depth budget (fail-closed).
- Cut-point-aware truncation repair: `"/>` / `""/>` / `=""/>` / `/>`
  depending on where the input died; fabricated closers in reverse
  nesting order with construct closers first.
- Consent-gated repair into a NEW file: INSERT / EDIT / DROP ops,
  each citing its finding code; atomic writes; refuses the original
  path and existing outputs.
- Per-character fidelity receipt: kept / repaired / dropped /
  fabricated, with tested identities; FABRICATED labeling.
- Entity arithmetic without expansion: memoized computed lengths,
  cycle detection, 1 MiB REFUSE threshold (billion laughs); external
  entities flagged, never resolved.
- Masking of credential-shaped values in every surface (evidence
  masks before windowing); injection-shaped content flagged as data.
- Deterministic Markdown + JSON reports and receipts; stable exit
  codes (0/1/2/3/4).
- 165 tests; CI matrix 3.10-3.13 with byte-replay determinism proof.
