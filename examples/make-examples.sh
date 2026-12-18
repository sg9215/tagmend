#!/usr/bin/env bash
# Regenerate every committed example artifact from the fixtures with
# the committed engine. Byte-replayable: running this twice produces
# identical bytes, which CI proves.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p examples/reports
rm -f examples/reports/*.md examples/reports/*.json
rm -f examples/fixtures/truncated-rss.xml.mended.xml
rm -f examples/fixtures/mismatched-pom.xml.mended.xml

for stem in truncated-rss mismatched-pom hostile clean; do
  if [ "$stem" = "clean" ]; then
    fixture="examples/fixtures/clean.svg"
  else
    fixture="examples/fixtures/$stem.xml"
  fi
  python3 tagmend.py audit "$fixture" \
    -o "examples/reports/$stem.report.md" \
    --report-json "examples/reports/$stem.report.json" > /dev/null \
    || true
done

# the consent repair of the truncation showcase: the mended copy plus
# the receipt (before/after verdicts, fidelity identity) are committed
python3 tagmend.py repair examples/fixtures/truncated-rss.xml --yes \
  -o examples/fixtures/truncated-rss.xml.mended.xml \
  > examples/reports/truncated-rss.repair.md || true

# the mismatched pom carries a flag-only residual (XM-022 bare
# attribute): the receipt honestly shows what still needs a human
python3 tagmend.py repair examples/fixtures/mismatched-pom.xml --yes \
  -o examples/fixtures/mismatched-pom.xml.mended.xml \
  > examples/reports/mismatched-pom.repair.md || true

echo "examples regenerated"
