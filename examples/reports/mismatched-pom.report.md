# tagmend audit - mismatched-pom.xml

- verdict: **BROKEN** (5 findings: 3 high, 2 med)
- input: 367 chars, 14 lines, 9 elements, max depth 4
- entity arithmetic: 0 declared, computed expansion 0 - 0 bytes ever expanded
- repairable findings: 3
- exit code: 1

| code | pos | sev | evidence | note |
|---|---|---|---|---|
| XM-022 | 10:14 | med | `runtime` | attribute without '=' and value |
| XM-022 | 10:21 | med | `</scope` | token in start-tag is not name="value" |
| XM-010 | 11:5 | high | `</dependency>` | close </dependency> crosses open <scope>; inner elements stay open |
| XM-008 | 12:3 | high | `</properties>` | close tag </properties> matches no open element (expected </dependencies>) |
| XM-010 | 13:1 | high | `</project>` | close </project> crosses open <dependencies>; inner elements stay open |

<!-- deterministic: same input, byte-identical report; credentials masked; entities never expanded -->
