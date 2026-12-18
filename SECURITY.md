# Security Policy

## Supported versions

Only the latest release line is supported.

## Reporting a vulnerability

Report privately to the maintainer contact in the repository owner
profile. Please include a minimal reproducer. Do **not** open a
public issue for a suspected vulnerability.

## Design posture (summary)

- The engine is read-only on input; repair writes only a new file,
  behind an explicit `--yes` consent gate, atomically, and refuses to
  overwrite the original or an existing file.
- No network, no subprocess, no eval/exec; the import set is
  whitelisted and pinned by tests.
- Entity expansion is never performed — bombs are detected by
  computed arithmetic and REFUSEd.
- External entities are flagged, never resolved.
- Inputs are bounded and fail closed; malformed input cannot loop the
  scanner (adversarial corpus test).
- Untrusted content is data: instruction-shaped text is flagged, not
  followed; credentials are masked in every report surface.

Details and honest limitations live in `references/threat-model.md`.
