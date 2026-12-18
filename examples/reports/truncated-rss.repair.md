# tagmend repair receipt - truncated-rss.xml -> truncated-rss.xml.mended.xml

- consent: --yes given; the original is never written
- before: BROKEN (6 findings) -> after: CLEAN (0 findings)
- ops applied: 5 (4 inserts, 1 edits, 0 drops)

## ops

| # | op | at | chars | code | label |
|---|---|---|---|---|---|
| 1 | edit | 280 | 1 | XM-015 | escape bare '&' as &amp; |
| 2 | insert | 341 | +8 | XM-002 | fabricated close </title> (truncation recovery) |
| 3 | insert | 341 | +7 | XM-002 | fabricated close </item> (truncation recovery) |
| 4 | insert | 341 | +10 | XM-002 | fabricated close </channel> (truncation recovery) |
| 5 | insert | 341 | +6 | XM-002 | fabricated close </rss> (truncation recovery) |

## fidelity

- kept verbatim: 340 / 341 chars (99.7%)
- repaired spans: 1 chars rewritten -> 5 chars produced
- dropped: 0 chars (0.0%) - every drop cited above
- fabricated (inserted): 35 chars - NOT present in the original
- identity: 341 original = 340 kept + 1 repaired + 0 dropped; output 376 chars

## residual findings

- none - re-audit of the mended copy is CLEAN

<!-- deterministic receipt; nothing was expanded, resolved or fetched -->
