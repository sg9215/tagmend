# tagmend audit - truncated-rss.xml

- verdict: **BROKEN** (6 findings: 5 high, 1 med)
- input: 341 chars, 9 lines, 7 elements, max depth 4
- entity arithmetic: 0 declared, computed expansion 0 - 0 bytes ever expanded
- repairable findings: 6
- exit code: 1

| code | pos | sev | evidence | note |
|---|---|---|---|---|
| XM-002 | 2:1 | high | `<rss version="2.0" xmlns:media="http://sea...` | element <rss> never closed |
| XM-002 | 3:3 | high | `<channel>` | element <channel> never closed |
| XM-015 | 6:79 | med | `& recove` | bare '&' in text (must be &amp;) |
| XM-002 | 7:5 | high | `<item>` | element <item> never closed |
| XM-002 | 8:7 | high | `<title>` | element <title> never closed |
| XM-001 | 9:1 | high | `<?xml version="1.0" encoding="UTF-8"?>\n<rs...` | input ends while at least one construct is still open (truncated document) |

<!-- deterministic: same input, byte-identical report; credentials masked; entities never expanded -->
