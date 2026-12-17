#!/usr/bin/env bash
# I-5 on Linux for the SC-C4-01 Stage A harness (CC-SA; RV-SA2 F-RVSA2-09). COLLECTION ONLY.
#
# Runs "python -m pytest --collect-only -q" twice in the SAME environment:
#   1. on commit 74abacbe12eb04e5bfa896e2802d884f37e87645 exactly;
#   2. on the same commit plus the 11 corrected files W-1 ... W-11 (bundle in ../bundle, checked by SHA-256).
# It requires identical node ids, zero ids from scripts/native_ds/, and a clean exit of both collections.
# It does NOT run any test, the probe or any DS case; it creates no account, changes no ACL, mounts nothing and
# uses no privilege. It must run as an ordinary user on a Linux host the founder has authorized for this purpose.
#
# Usage: i5_linux_collect.sh <clean clone of the repository> <bundle dir with the 11 files> <output dir>
# The clone must already have its Python environment (python -m pip install -e ".[dev]") prepared under a separate
# authorization; this script installs nothing.
set -euo pipefail

BASE=74abacbe12eb04e5bfa896e2802d884f37e87645
REPO=$(cd "$1" && pwd); BUNDLE=$(cd "$2" && pwd); OUT=$(mkdir -p "$3" && cd "$3" && pwd)
export PYTHONDONTWRITEBYTECODE=1

[ "$(uname -s)" = "Linux" ] || { echo "STOP: not Linux"; exit 2; }
[ "$(id -u)" != "0" ] || { echo "STOP: do not run as root"; exit 2; }
cd "$REPO"
git -c advice.detachedHead=false checkout --quiet "$BASE"
[ "$(git rev-parse HEAD)" = "$BASE" ] || { echo "STOP: HEAD is not the base"; exit 2; }
[ -z "$(git status --porcelain)" ] || { echo "STOP: the clone is not clean"; exit 2; }

{
  echo "utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; uname -a; cat /etc/os-release 2>/dev/null | head -4
  echo "python: $(command -v python)"; python -VV; python -m pytest --version
  echo "uid: $(id -u)"; echo "HEAD: $(git rev-parse HEAD)"
  python -m pip freeze --all
  env | grep -E '^(PYTHON|PYTEST)' | sort || true
} > "$OUT/environment.txt" 2>&1

python -m pytest --collect-only -q -p no:cacheprovider > "$OUT/collect_base_linux.txt" 2>&1 \
  || { echo "STOP: base collection failed"; exit 1; }

# put the 11 audited files in place and verify every hash before collecting again
(cd "$BUNDLE/files" && sha256sum -c ../R1_inventory.sha256) > "$OUT/bundle_check.txt"
mkdir -p scripts/native_ds .github/workflows
while read -r hash path; do
  cp "$BUNDLE/files/$path" "$path"
  [ "$(sha256sum "$path" | cut -c1-64)" = "$hash" ] || { echo "STOP: $path differs from the inventory"; exit 1; }
done < "$BUNDLE/R1_inventory.sha256"
git status --porcelain > "$OUT/git_status_with_files.txt"

python -m pytest --collect-only -q -p no:cacheprovider > "$OUT/collect_branch_linux.txt" 2>&1 \
  || { echo "STOP: branch collection failed"; exit 1; }

grep '::' "$OUT/collect_base_linux.txt" > "$OUT/ids_base_linux.txt"
grep '::' "$OUT/collect_branch_linux.txt" > "$OUT/ids_branch_linux.txt"
if diff -u "$OUT/ids_base_linux.txt" "$OUT/ids_branch_linux.txt" > "$OUT/ids_diff_linux.txt"; then same=yes; else same=no; fi
native=$(grep -c 'native_ds' "$OUT/collect_branch_linux.txt" || true)
errors=$(grep -ciE '^(ERROR|E   )' "$OUT/collect_branch_linux.txt" || true)

# leave the clone exactly as found
while read -r hash path; do rm -f "$path"; done < "$BUNDLE/R1_inventory.sha256"
rmdir scripts/native_ds 2>/dev/null || true
[ -z "$(git status --porcelain)" ] || echo "WARNING: clone not clean after cleanup" | tee -a "$OUT/summary.txt"

{
  echo "base ids: $(wc -l < "$OUT/ids_base_linux.txt")"
  echo "branch ids: $(wc -l < "$OUT/ids_branch_linux.txt")"
  echo "identical: $same"
  echo "lines mentioning native_ds: $native"
  echo "collection error lines: $errors"
  sha256sum "$OUT/ids_base_linux.txt" "$OUT/ids_branch_linux.txt"
} | tee -a "$OUT/summary.txt"
(cd "$OUT" && sha256sum ./*.txt > MANIFEST.sha256)

if [ "$same" = yes ] && [ "$native" = 0 ] && [ "$errors" = 0 ]; then echo "I-5 LINUX: PASS"; exit 0; fi
echo "I-5 LINUX: FAIL"; exit 1
