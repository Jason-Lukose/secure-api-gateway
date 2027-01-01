#!/bin/sh
# parallel.sh --http1.1|--http2: 20 requests at once, straight to the backend.
set -- "$1" $(for i in $(seq 20); do echo "-o /dev/null https://backend.lab.test:9444/delay?ms=100"; done)
now() { awk '{ printf "%d", $1 * 1000 }' /proc/uptime; } # BusyBox has no finer clock
start=$(now)
curl -s -Z --parallel-max 20 --cacert /lab/certs/ca.pem --cert /lab/certs/client.pem --key /lab/certs/client-key.pem "$@"
echo "time: about $(($(now) - start)) ms"
