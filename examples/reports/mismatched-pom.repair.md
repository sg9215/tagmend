# tagmend repair receipt - mismatched-pom.xml -> mismatched-pom.xml.mended.xml

- consent: --yes given; the original is never written
- before: BROKEN (5 findings) -> after: BROKEN (2 findings)
- ops applied: 3 (2 inserts, 0 edits, 1 drops)

## ops

| # | op | at | chars | code | label |
|---|---|---|---|---|---|
| 1 | insert | 326 | +8 | XM-010 | fabricated close </scope> (auto-close to reach </dependency>) |
| 2 | drop | 342 | 13 | XM-008 | drop mismatched close </properties>; the stack closes at end of input |
| 3 | insert | 356 | +15 | XM-010 | fabricated close </dependencies> (auto-close to reach </project>) |

## fidelity

- kept verbatim: 354 / 367 chars (96.5%)
- repaired spans: 0 chars rewritten -> 0 chars produced
- dropped: 13 chars (3.5%) - every drop cited above
- fabricated (inserted): 23 chars - NOT present in the original
- identity: 367 original = 354 kept + 0 repaired + 13 dropped; output 377 chars

## residual findings (need a human)

- XM-022 10:14 - attribute without '=' and value
- XM-022 10:21 - token in start-tag is not name="value"

<!-- deterministic receipt; nothing was expanded, resolved or fetched -->
