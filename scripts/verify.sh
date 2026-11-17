#!/usr/bin/env bash
# The definition of passing. Run from the repository root.
set -uo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$(pwd)/src"

echo "== 1. unit tests =="
python3 -m unittest discover -s tests -v || exit 1

echo "== 2. golden behaviour lock =="
python3 scripts/behavior_lock.py check || exit 1

echo "== 3. forbidden constructs =="
python3 scripts/check_safety.py || exit 1

echo "== 3b. prose audit =="
python3 scripts/check_prose.py || exit 1

echo "== 3c. vendored skill integrity =="
python3 scripts/check_skills.py || exit 1

echo "== 4. determinism =="
python3 run.py scan tests/fixtures --format json --out /tmp/coldread-a.json >/dev/null
python3 run.py scan tests/fixtures --format json --out /tmp/coldread-b.json >/dev/null
if ! cmp -s /tmp/coldread-a.json /tmp/coldread-b.json; then
  echo "two identical runs produced different JSON"
  exit 1
fi
echo "byte-identical"

echo "== 5. gate exit codes =="
python3 run.py gate tests/fixtures/clean >/tmp/coldread-clean.txt 2>&1
clean_code=$?
python3 run.py gate tests/fixtures/adversarial >/tmp/coldread-adv.txt 2>&1
adv_code=$?
echo "clean exit=$clean_code  adversarial exit=$adv_code"
if [ "$clean_code" -ne 0 ] && [ "$clean_code" -ne 1 ]; then
  echo "clean fixture gate must be 0 or 1"; exit 1
fi
if [ "$adv_code" -ne 2 ]; then
  echo "adversarial fixture gate must be 2 (block)"; cat /tmp/coldread-adv.txt; exit 1
fi

echo "ALL CHECKS PASSED"
