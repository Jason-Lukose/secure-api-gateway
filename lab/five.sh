#!/bin/sh
# Five requests, one after the other, on one curl connection.
set -- $(for i in 1 2 3 4 5; do echo "-o /dev/null http://api.acme.test:8080/orders/ok"; done)
curl -s -w 'connections opened %{num_connects}, first byte after %{time_starttransfer} s\n' "$@"
