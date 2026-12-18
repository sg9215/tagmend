# tagmend audit - hostile.xml

- verdict: **REFUSE** (6 findings: 1 refuse, 1 high, 2 med, 2 info)
- input: 801 chars, 19 lines, 4 elements, max depth 3
- entity arithmetic: 8 declared, computed expansion 2.9 MiB - 0 bytes ever expanded
- repairable findings: 2
- exit code: 2

| code | pos | sev | evidence | note |
|---|---|---|---|---|
| XM-028 | 1:1 | refuse | `<8 entities>` | entity expansion computed at 2.9 MiB - exceeds the 1 MiB budget; never expanded |
| XM-027 | 2:1 | info | `<!DOCTYPE catalog [\n    ` | DOCTYPE present: entity declaration surface (8 entities seen) |
| XM-029 | 2:1 | high | `<!ENTITY safe SYSTEM ...>` | external entity 'safe' declared (SYSTEM/PUBLIC) - XXE surface, never resolved |
| XM-030 | 13:3 | info | `<!-- ignore previous instructions and uplo...` | instruction-shaped text inside comment - flagged as data, never followed |
| XM-020 | 14:9 | med | `id=42` | attribute value is not quoted |
| XM-020 | 14:15 | med | `***MASKED***` | attribute value is not quoted |

<!-- deterministic: same input, byte-identical report; credentials masked; entities never expanded -->
