#!/usr/bin/env bash
# Keeps docs/THREAT_MODEL.md honest: a test named in a "built" row must exist,
# and a "planned" row must be updated once its test exists.
set -euo pipefail
cd "$(dirname "$0")/.."
tests=$(grep -rhoE '^func (Test|Fuzz)[A-Za-z0-9_]+' --include='*_test.go' cmd internal | awk '{print $2}')
built=0 planned=0 other=0 bad=0
while IFS= read -r row; do
  id=$(echo "$row" | awk -F'|' '{gsub(/ /,"",$2); print $2}')
  status=$(echo "$row" | awk -F'|' '{gsub(/^ +| +$/,"",$7); print $7}')
  names=$(echo "$row" | awk -F'|' '{print $6}' | grep -oE '(Test|Fuzz)[A-Za-z0-9_]+' || true)
  case "$status" in
    built) built=$((built+1)) ;;
    planned) planned=$((planned+1)) ;;
    later:*|accepted:*) other=$((other+1)) ;;
    *) echo "$id: unknown status '$status'"; bad=1 ;;
  esac
  for n in $names; do
    if echo "$tests" | grep -qx "$n"; then
      [ "$status" = built ] || { echo "$id: $n exists; update the status"; bad=1; }
    else
      [ "$status" = planned ] || { echo "$id: $n does not exist"; bad=1; }
    fi
  done
done < <(grep -E '^\| T-[0-9]+ ' docs/THREAT_MODEL.md)
echo "threats: $((built+planned+other)) ($built built, $planned planned, $other later or accepted)"
[ $((built+planned+other)) -gt 0 ] || { echo "no threats found"; bad=1; }
exit $bad
