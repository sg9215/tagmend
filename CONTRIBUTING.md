# Contributing

Thanks for considering a contribution. This project is deliberately
small: one file of engine, one of tests discipline, and a hard
security contract.

## Ground rules

1. **Zero dependencies.** Stdlib only, Python >= 3.10. Any PR adding
   an import outside the whitelisted set will be declined unless the
   whitelist and its pinning test are updated with a very good reason.
2. **Determinism is a contract.** Same input, byte-identical reports,
   plans and receipts. No timestamps, no randomness, no absolute
   paths in output.
3. **Never write the original file.** Audit stays read-only; repair
   writes a new path only, behind `--yes`.
4. **Never resolve entities.** Entity handling stays arithmetic.
5. **Every behavior change ships with tests** — both directions for
   finding codes (fires / does not fire), a fidelity identity check
   if ops changed, and a regression test referencing the bug.
6. **Run the suite before pushing:**

   ```bash
   cd tests && python3 -m unittest discover -v
   bash examples/make-examples.sh      # must stay byte-replayable
   ```

7. **Examples must be real artifacts.** Regenerate them from fixtures
   with the committed engine; never hand-edit a report.

## Adding a finding code

- Add it to `TAXONOMY`, `references/finding-codes.md`, and the
  `codes` command output.
- Both-directions tests are mandatory.
- If it is repairable, the op must cite the code, appear in the plan
  and receipt, and be covered by the fidelity identity tests.

## Adding a repair op

Keep ops minimal and non-overlapping; sorted by offset; the assembly
must pass the output-length identity. Fabricated content must be
labeled FABRICATED.

## Style

PEP 8, lines under ~100 characters, module docstring stays truthful.
The CHANGELOG gains an entry per release.
