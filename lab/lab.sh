#!/usr/bin/env bash
# The networking lab (S-36, S-37). Everything runs in containers on a private
# network that only this lab uses.
#   lab.sh run [folder]   captures and five faults; saves the output
#   lab.sh practice       breaks one thing without saying what
#   lab.sh reveal         says what it was, and removes the lab
#   lab.sh down           removes the lab
set -euo pipefail
cd "$(dirname "$0")/.."
files=tmp/lab
c() { docker compose -f lab/compose.yaml "$@"; }
box() { c exec -T box sh -c "$1"; }
backend() { c exec -T backend sh -c "$1"; }

# openssl in a container of its own, without any network.
in_certs() { docker run --rm --network none -v "$PWD/$files:/lab" gateway-lab-tools sh -c "cd /lab/certs && $1"; }

# certificate NAME SUBJECT KIND END: signed by the lab's own authority.
certificate() {
  in_certs "openssl ecparam -name prime256v1 -genkey -noout -out $1-key.new &&
    openssl req -new -key $1-key.new -subj '/CN=$2' -addext 'subjectAltName=DNS:$2' -addext 'extendedKeyUsage=$3' |
    openssl x509 -req -CA ca.pem -CAkey ca-key.pem -copy_extensions copyall -not_before 20200101000000Z -not_after $4 -out $1.new 2>/dev/null &&
    mv $1-key.new $1-key.pem && mv $1.new $1.pem"
}
# Stops everything and deletes the lab's private keys.
remove() { c down --remove-orphans >/dev/null 2>&1 || true; rm -rf $files/certs; }
good_certificate() { certificate server backend.lab.test serverAuth 20491231000000Z; }

up() {
  mkdir -p $files/bin $files/certs
  CGO_ENABLED=0 GOOS=linux go build -o $files/bin/ ./cmd/gateway ./cmd/samplebackend
  docker build -q -t gateway-lab-tools lab >/dev/null
  c down --remove-orphans >/dev/null 2>&1 || true
  in_certs "rm -f * && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca-key.pem -out ca.pem -days 30 -subj '/CN=lab authority' 2>/dev/null"
  good_certificate
  certificate client gateway clientAuth 20491231000000Z
  c up -d >/dev/null 2>&1
  for _ in $(seq 50); do box 'curl -sf -o /dev/null http://api.acme.test:8080/orders/ok' && return; sleep 0.2; done
  echo "the lab did not start" >&2; c logs --tail 20 >&2; exit 1
}

# A new connection to the backend: the gateway would otherwise keep using an old
# one, which hides faults in DNS, TLS, and firewalls.
fresh() { c restart -t 1 box >/dev/null 2>&1; for _ in $(seq 50); do box 'nc -z 127.0.0.1 8080 2>/dev/null' && return; sleep 0.1; done; return 1; }

set_dns() { c exec -T dns sh -c "echo '127.0.0.1 api.acme.test
$1 backend.lab.test' >/tmp/hosts && kill -HUP \$(pidof dnsmasq)"; }

break_it() {
  case $1 in
  dns) set_dns 10.77.0.53; fresh ;;
  certificate) certificate server backend.lab.test serverAuth 20251231000000Z; fresh ;;
  port) backend 'iptables -I INPUT -p tcp --dport 9444 -j DROP'; fresh ;;
  # Callers that finish one request and then keep the connection open. Callers that
  # send nothing do not work: the gateway drops them after 5 seconds.
  connections) c exec -d box /conf/hold.sh; sleep 1 ;;
  slow) backend 'echo 3000 >/tmp/slow'; fresh ;;
  esac
}
repair() {
  set_dns 10.77.0.10
  good_certificate
  backend 'iptables -F INPUT; rm -f /tmp/slow'
  fresh
}

# show TITLE COMMAND: runs it in the box and prints both, like a terminal.
show() {
  printf '\n# %s\n$ %s\n' "$1" "$2"
  box "$2" 2>&1 || printf '(exit code %s)\n' $?
}
symptom='curl -s -m 8 -w "\nstatus %{http_code} after %{time_total} s\n" http://api.acme.test:8080/orders/ok'
gateway_log() { printf '\n# What the gateway logged\n'; c logs --no-log-prefix --tail "${1:-1}" box; }
# want FILE PATTERN: the saved output must show it, or the lab failed.
want() { grep -qE -- "$2" "$1" || { echo "FAIL $1 does not show: $2" >&2; exit 1; }; echo "ok   $(basename "$1" .txt): $2"; }

case "${1:-}" in
run)
  out=${2:-$files/out}; mkdir -p "$out"
  trap remove EXIT
  up
  . lab/normal.sh
  . lab/faults.sh
  echo "saved in $out" ;;
practice)
  up
  faults=(dns certificate port connections slow)
  fault=${faults[RANDOM % 5]}
  echo "$fault" >$files/fault
  break_it "$fault" >/dev/null 2>&1
  cat <<'TEXT'
One of five things is broken. Find out which, and prove it.
  Open the box:  docker compose -f lab/compose.yaml exec box sh
  Then start:    curl -v http://api.acme.test:8080/orders/ok
  Gateway log:   docker compose -f lab/compose.yaml logs box --tail 5
The tools are dig, curl, openssl, nc, ss, and tcpdump. The backend is
backend.lab.test:9444 and should be 10.77.0.10. Afterwards: make lab-reveal
TEXT
  ;;
reveal)
  [ -f $files/fault ] || { echo "nothing was broken; start with: make lab-practice" >&2; exit 1; }
  echo "The fault was: $(cat $files/fault). See docs/NETWORKING.md."
  rm -f $files/fault
  remove ;;
down) remove ;;
*) echo "usage: $0 run [folder] | practice | reveal | down" >&2; exit 2 ;;
esac
