# Sourced by lab.sh: one healthy request, seen from every side (S-36).

# A new gateway has no connection to the backend yet, so the first request shows
# everything: lookups, both TCP connections, and the TLS handshake.
fresh
f=$out/1-first-request.txt
{
  echo "# One request through a gateway that has just started. Every packet in the box."
  box '/conf/capture.sh /tmp/first.pcap any "port 53 or port 8080 or port 9444" \
    "curl -s -o /dev/null -w \"lookup %{time_namelookup}  connect %{time_connect}  first byte %{time_starttransfer}  total %{time_total}  (seconds since the start)\n\" http://api.acme.test:8080/orders/ok"
    tcpdump -r /tmp/first.pcap -n -tttt 2>/dev/null | cut -d" " -f2- | sed "s/  */ /g"'
  gateway_log
} >"$f"
want "$f" 'A\? api.acme.test'
want "$f" 'A\? backend.lab.test'
want "$f" '9444: Flags \[S\]'
want "$f" '"status":200'

f=$out/2-tls-handshake.txt
client='-CAfile /lab/certs/ca.pem -cert /lab/certs/client.pem -key /lab/certs/client-key.pem'
{
  show "The handshake, message by message" "echo | openssl s_client -connect backend.lab.test:9444 -servername backend.lab.test -alpn h2,http/1.1 $client -verify_return_error -msg 2>&1 | grep -E '^(>>>|<<<)' | grep -v 'RecordHeader\|InnerContent\|ChangeCipherSpec'"
  show "What both sides agreed on" "echo | openssl s_client -connect backend.lab.test:9444 -servername backend.lab.test -alpn h2,http/1.1 $client -verify_return_error 2>&1 | grep -E 'Protocol *:|^New,|ALPN|Verif|subject=|issuer=|Peer Temp|Negotiated|Acceptable|CN *='"
  show "Without the gateway's certificate" 'curl -sS --cacert /lab/certs/ca.pem https://backend.lab.test:9444/ok'
} >"$f"
want "$f" 'ClientHello'
want "$f" 'CertificateRequest'
want "$f" 'ALPN protocol: h2'
want "$f" 'certificate required|alert'

# The same 20 requests at once, in both versions.
f=$out/3-http1-and-http2.txt
tls='--cacert /lab/certs/ca.pem --cert /lab/certs/client.pem --key /lab/certs/client-key.pem'
count='grep -c "9444: Flags \[S\]"'
{
  for version in http1.1 http2; do
    printf '\n# 20 requests at once with %s, 100 ms each in the backend\n' "$version"
    box "/conf/capture.sh /tmp/v.pcap eth0 'tcp port 9444' '/conf/parallel.sh --$version'
      echo \"new TCP connections: \$(tcpdump -r /tmp/v.pcap -n 2>/dev/null | $count)\"
      echo \"packets: \$(tcpdump -r /tmp/v.pcap -n 2>/dev/null | wc -l)\""
  done
} >"$f"
one=$(grep 'new TCP' "$f" | sed -n 1p | grep -oE '[0-9]+$'); two=$(grep 'new TCP' "$f" | sed -n 2p | grep -oE '[0-9]+$')
[ "$one" -gt "$two" ] || { echo "FAIL HTTP/1.1 opened $one connections and HTTP/2 opened $two" >&2; exit 1; }
echo "ok   3-http1-and-http2: $one connections with HTTP/1.1, $two with HTTP/2"

f=$out/4-connection-reuse.txt
fresh
{
  echo "# Five requests on one curl connection, through a gateway that has just started"
  box '/conf/capture.sh /tmp/r.pcap any "tcp port 8080 or tcp port 9444" "/conf/five.sh"
    echo "new connections to the gateway: $(tcpdump -r /tmp/r.pcap -n 2>/dev/null | grep -c "8080: Flags \[S\]")"
    echo "new connections to the backend: $(tcpdump -r /tmp/r.pcap -n 2>/dev/null | grep -c "9444: Flags \[S\]")"'
  printf '\n# The gateway'"'"'s own time for each of them\n'
  c logs --no-log-prefix --tail 5 box | grep -oE '"duration_ms":[0-9.]+'
} >"$f"
want "$f" 'connections to the backend: 1$'
