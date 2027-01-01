#!/bin/sh
# 20 callers that each make one request and then keep the connection open. The
# gateway closes an unused one after a minute, and then they come back.
for _ in $(seq 20); do
  while :; do
    { printf 'GET /orders/stats HTTP/1.1\r\nHost: api.acme.test\r\n\r\n'; sleep 50; } | nc 127.0.0.1 8080 >/dev/null
  done &
done
wait
