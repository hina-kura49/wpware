#!/usr/bin/env bash
# Runs a real scan with the given wpware binary and checks that the YARA engine ran.
# Catches binaries that start (`--version` works) but die once yara-x compiles its rules,
# e.g. a macOS build signed with the hardened runtime but without the needed entitlement.
#   usage: scripts/smoke-scan.sh path/to/wpware
set -uo pipefail

bin="$1"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir/site"
# A one-line web shell that two built-in YARA rules flag as critical.
printf '%s\n' '<?php @eval(base64_decode($_POST["x"])); ?>' > "$dir/site/shell.php"

"$bin" scan --offline --no-checksums --json --lang en -o "$dir/report.json" "$dir/site"
code=$?
# 4 = a critical finding (see exit_code in crates/wpware/src/main.rs)
if [ "$code" -ne 4 ]; then
  echo "::error::wpware scan exited with $code (expected 4); 137 means it was killed, e.g. by the hardened runtime"
  exit 1
fi
if ! grep -q '"yara\.request_to_eval"' "$dir/report.json"; then
  echo "::error::wpware scan did not report the YARA finding"
  cat "$dir/report.json"
  exit 1
fi
echo "smoke scan OK: exit $code, YARA finding reported"
