#!/usr/bin/env bash
# Runs the code in docs/QUICKSTART.md exactly as written, so that the guide stays
# true. Called by `local.sh quickstart`, which starts the gateway.
set -euo pipefail
cd "$(dirname "$0")/.."
block() { # language, text the block must contain
  awk -v lang="\`\`\`$1" -v want="$2" '
    $0==lang {on=1; text=""; next}
    on && $0=="```" {on=0; if (index(text, want)) {printf "%s", text; exit}; next}
    on {text=text $0 "\n"}' docs/QUICKSTART.md
}
block sh 'curl -i' >tmp/quickstart-call.sh
block python 'verify_webhook' >tmp/quickstart.py
block sh 'quickstart.py' >tmp/quickstart-run.sh
bash -eu tmp/quickstart-call.sh >tmp/quickstart.out 2>/dev/null
grep -q ' 200 ' tmp/quickstart.out && echo "ok    the API call works"
bash -eu tmp/quickstart-run.sh | tee tmp/quickstart.out
grep -qxF "verified: order.shipped {'order': 'o-1'}" tmp/quickstart.out
echo "ok    the webhook arrives and verifies"
