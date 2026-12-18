# The four committed fixtures

| fixture | story | verdict |
|---|---|---|
| `truncated-rss.xml` | an RSS feed the model generated until the token limit hit — ends mid-`<title>`, one bare `&` in the description | BROKEN, mends to CLEAN |
| `mismatched-pom.xml` | a hand-edited Maven POM: `</properties>` closing `<dependencies>`, a bare `scope runtime` attribute, unclosed elements | BROKEN, mends with an honest XM-022 residual |
| `hostile.xml` | the attack file: a billion-laughs chain (2.9 MiB computed, never expanded), an external entity, injection-shaped comment, an unquoted attribute whose value is credential-shaped | REFUSE |
| `clean.svg` | the control: namespaces, CDATA, entity refs, all legal | CLEAN |

## Artifacts

- `reports/*.report.md` / `*.report.json` — byte-pinned audit reports
  (masked evidence, computed entity arithmetic, exit codes).
- `fixtures/*.mended.xml` — the consent-gated repair output.
- `reports/*.repair.md` — the receipts: before/after verdicts, the
  ops table (every op cites its finding code), the fidelity identity,
  and residual findings where a human is still needed.

`make-examples.sh` regenerates everything from the fixtures with the
committed engine; CI runs it twice and diffs the bytes — determinism
is proven, not claimed.
