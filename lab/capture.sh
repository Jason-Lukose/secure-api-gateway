#!/bin/sh
# capture.sh FILE INTERFACE FILTER COMMAND: records packets while COMMAND runs.
# Without immediate mode, packets still wait in a buffer when tcpdump is stopped.
: >/tmp/tcpdump.log
tcpdump --immediate-mode -i "$2" -s 0 -U -n -w "$1" "$3" 2>/tmp/tcpdump.log &
pid=$!
for _ in $(seq 50); do grep -q 'listening on' /tmp/tcpdump.log && break; sleep 0.1; done
sh -c "$4"
sleep 0.5 # the last packets
kill "$pid"
wait "$pid" 2>/dev/null
if ! grep -q '^0 packets dropped' /tmp/tcpdump.log || grep -q '^0 packets captured' /tmp/tcpdump.log; then
  echo "the capture is incomplete: $(cat /tmp/tcpdump.log)" >&2
  exit 1
fi
