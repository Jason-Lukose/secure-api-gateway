# Sourced by lab.sh: five deliberate faults (S-37). Each file holds the symptom,
# the commands that find the cause, and the proof. Then the fault is repaired and
# the same request must work again.

end_fault() {
  repair
  show "Repaired: the same request" "$symptom" >>"$1"
  tail -2 "$1" | grep -q 'status 200' || { echo "FAIL $1: still broken after the repair" >&2; exit 1; }
}

f=$out/fault-1-wrong-dns.txt
break_it dns
{
  show "Symptom" "$symptom"
  gateway_log 2
  show "Which address does the name have?" 'dig +noall +answer backend.lab.test'
  show "Does anything listen there?" 'nc -zv -w 3 backend.lab.test 9444'
  show "Proof: the right address works, with the same name in TLS" "curl -s $tls --resolve backend.lab.test:9444:10.77.0.10 https://backend.lab.test:9444/ok"
} >"$f"
want "$f" 'status 502'
want "$f" '"error":".*connection refused'
want "$f" 'A	10\.77\.0\.53'
want "$f" '"status":"ok"'
end_fault "$f"

f=$out/fault-2-expired-certificate.txt
break_it certificate
{
  show "Symptom" "$symptom"
  gateway_log 2
  show "Is the port open?" 'nc -zv -w 3 backend.lab.test 9444'
  show "Who is it, and until when?" "echo | openssl s_client -connect backend.lab.test:9444 -servername backend.lab.test $client 2>/dev/null | openssl x509 -noout -subject -dates; date -u"
  show "Proof: the check of the date is what fails" "echo | openssl s_client -connect backend.lab.test:9444 -servername backend.lab.test $client 2>&1 | grep -m 2 -i 'verif.*error\|verify return code'"
} >"$f"
want "$f" 'status 502'
want "$f" '"error":".*certificate has expired'
want "$f" 'notAfter=Dec 31 00:00:00 2025'
want "$f" 'certificate has expired'
end_fault "$f"

f=$out/fault-3-blocked-port.txt
break_it port
{
  show "Symptom" "$symptom"
  gateway_log 2
  show "The name is right" 'dig +short backend.lab.test'
  show "The machine is up" 'ping -c 1 -W 2 backend.lab.test | grep -E "transmitted|time="'
  show "The port: no answer at all" 'nc -zv -w 3 backend.lab.test 9444'
  show "A port where nothing listens answers at once" 'nc -zv -w 3 backend.lab.test 9445'
  show "Proof: our SYN goes out again and again, and nothing comes back" 'timeout 5 tcpdump --immediate-mode -i eth0 -n "tcp port 9444" 2>/dev/null & sleep 1; nc -z -w 3 backend.lab.test 9444; wait'
  printf '\n# The cause, on the backend\n$ iptables -L INPUT -n -v\n'
  backend 'iptables -L INPUT -n -v'
} >"$f"
want "$f" 'status 50[24]'
want "$f" '9445.*refused'
want "$f" 'Flags \[S\]'
want "$f" 'DROP'
! grep -q 'Flags \[S\.\]' "$f" || { echo "FAIL $f: the blocked port answered" >&2; exit 1; }
end_fault "$f"

f=$out/fault-4-exhausted-connections.txt
break_it connections
{
  show "Symptom" "$symptom"
  printf '\n# Lines for /orders/ok in the gateway log during those 8 seconds: %s\n' "$(c logs --no-log-prefix --since 8s box | grep -c '/orders/ok' || true)"
  show "TCP still connects, because the kernel accepts for the program" 'nc -zv -w 3 127.0.0.1 8080'
  show "Open connections to the gateway, whose limit here is 20" 'ss -Htn state established "( dport = :8080 )" | wc -l'
  show "Who holds them? (program and count)" 'ss -Htnp state established "( dport = :8080 )" | grep -o "((\"[a-z]*\"" | sort | uniq -c'
  show "Proof: once they let go, the same request works" 'pkill -f "[h]old.sh"; pkill -x nc; sleep 1; curl -s -m 8 -w "\nstatus %{http_code} after %{time_total} s\n" http://api.acme.test:8080/orders/ok'
} >"$f"
want "$f" 'status 000 after 8'
want "$f" 'those 8 seconds: 0$'
want "$f" '20 \(\("nc"'
want "$f" 'status 200'
end_fault "$f"

f=$out/fault-5-slow-backend.txt
break_it slow
{
  show "Symptom" "$symptom"
  gateway_log 2
  show "The network is fast" 'ping -c 3 -i 0.2 backend.lab.test | tail -1'
  show "Proof: without the gateway it is just as slow, and TCP is not the slow part" "curl -s -o /dev/null $tls -w 'lookup %{time_namelookup}  TCP %{time_connect}  TLS %{time_appconnect}  first byte %{time_starttransfer}\n' https://backend.lab.test:9444/ok"
} >"$f"
want "$f" 'status 504 after 1'
want "$f" 'TCP 0\.00.*TLS 0\.0.*first byte 3\.'
end_fault "$f"
