# What happens on the network

Everything here comes from captures of this project, made by `make lab`. The raw output is in [results/2026-12-31-networking](results/2026-12-31-networking/README.md). Packets below are shortened.

The lab is a private Docker network without internet access:

```mermaid
flowchart LR
  subgraph box["box 10.77.0.20"]
    curl -->|"HTTP/1.1, no TLS"| gw[gateway :8080]
  end
  box -->|"lookups, UDP 53"| dns["dns 10.77.0.53"]
  gw -->|"HTTP/2 over mutual TLS"| be["backend 10.77.0.10:9444"]
```

## One request, step by step

`curl http://api.acme.test:8080/orders/ok`, sent to a gateway that has just started. Zero is the first packet. Source: [1-first-request.txt](results/2026-12-31-networking/1-first-request.txt).

| From (ms) | Took (ms) | What happens |
|---|---|---|
| 0.00 | 0.2 | curl looks up `api.acme.test` |
| 0.32 | 0.03 | curl and the gateway: TCP handshake |
| 0.42 | 1.2 | curl sends the request; the gateway chooses the route and prepares the call |
| 1.59 | 0.2 | The gateway looks up `backend.lab.test` |
| 1.99 | 0.04 | Gateway and backend: TCP handshake |
| 2.04 | **11.2** | Gateway and backend: TLS handshake |
| 13.24 | 2.2 | HTTP/2 starts, and the request goes out |
| 15.43 | 0.7 | The backend answers |
| 16.11 | 0.3 | The gateway passes the answer to curl |

**About two thirds of the time is the TLS handshake.** That work is only needed for a new connection, which is why the gateway keeps connections open.

From the TLS handshake on, the packets to the backend are encrypted. I matched them to steps by their order, direction, and size.

### DNS lookup

```
10.77.0.20 > 10.77.0.53.53: AAAA? backend.lab.test.
10.77.0.20 > 10.77.0.53.53: A? backend.lab.test.
10.77.0.53.53 > 10.77.0.20: 1/0/1 A 10.77.0.10
10.77.0.53.53 > 10.77.0.20: 0/0/1
```

Two questions go out at once: one for an IPv6 address (`AAAA`) and one for IPv4 (`A`). Only IPv4 has an answer here. Each is one small UDP packet each way, with no connection first.

The gateway checks the address it got, then connects to exactly that address. If it looked the name up again, an attacker's DNS server could give a safe address first and a private one second ([ADR 13](adr/0013-check-addresses-when-connecting.md)).

### TCP handshake

```
10.77.0.20.53716 > 10.77.0.10.9444: Flags [S],  seq 2613256165
10.77.0.10.9444 > 10.77.0.20.53716: Flags [S.], seq 222896995, ack 2613256166
10.77.0.20.53716 > 10.77.0.10.9444: Flags [.],  ack 1
```

SYN, SYN-ACK, ACK. Each side picks a starting number and confirms the other's by adding one. After that, both can notice lost or reordered data. This costs one round trip before any data can be sent.

### TLS handshake

Seen by `openssl` in [2-tls-handshake.txt](results/2026-12-31-networking/2-tls-handshake.txt). `>>>` is the client, and `<<<` is the backend.

```
>>> ClientHello            what I support, the name I want, my key share
<<< ServerHello            what we use, my key share; encrypted from here on
<<< EncryptedExtensions    we will speak HTTP/2
<<< CertificateRequest     show me your certificate too
<<< Certificate            who I am
<<< CertificateVerify      proof that I hold the matching private key
<<< Finished               nobody changed these messages
>>> Certificate            who I am (this makes it mutual TLS)
>>> CertificateVerify      proof
>>> Finished
```

- **One round trip** in TLS 1.3, because the client sends its key share at once.
- **The names match, or it stops.** The client checks the certificate's name, dates, and signer.
- **ALPN** chooses the protocol inside the handshake, so HTTP/2 costs no extra trip. Here: `ALPN protocol: h2`.
- **Mutual:** without the gateway's certificate, the backend answers `alert certificate required`.

The signatures need real computing. That, not the network, is why this step is the slowest on a laptop. Between distant cities, the round trips would matter more.

## HTTP/1.1 and HTTP/2

Twenty requests at once, straight to the backend, which waits 100 ms before each answer. Source: [3-http1-and-http2.txt](results/2026-12-31-networking/3-http1-and-http2.txt).

| | HTTP/1.1 | HTTP/2 |
|---|---|---|
| New TCP connections | 20 | 1 |
| Packets | 319 | 78 |
| Time | about 160 ms | about 110 ms |

- **HTTP/1.1** is text, and a connection carries one request at a time. Twenty at once need twenty connections, each with its own TCP and TLS handshake.
- **HTTP/2** cuts requests into numbered pieces, called streams, and mixes them on one connection. It also compresses headers.
- **The price:** all streams share one TCP connection. One lost packet holds up all of them until it is sent again. HTTP/3 fixes that by replacing TCP.

The times are from one run, so read them as a direction and not as a benchmark.

The gateway speaks HTTP/2 to HTTPS backends that offer it, and HTTP/1.1 to the others. Callers reach it with HTTP/1.1 today, because it has no TLS of its own yet.

## Reusing connections

Five requests, one after the other. Source: [4-connection-reuse.txt](results/2026-12-31-networking/4-connection-reuse.txt).

| Request | New connections | First byte |
|---|---|---|
| 1 | 2 (caller to gateway, gateway to backend) | 18.3 ms |
| 2 | 0 | 1.4 ms |
| 3 | 0 | 1.0 ms |
| 4 | 0 | 0.6 ms |
| 5 | 0 | 0.7 ms |

Reuse hides problems. **A wrong DNS record or an expired certificate does nothing to a connection that is already open.** The failure appears later, when a new one is needed, perhaps long after the change that caused it. In the lab, the gateway is restarted after such a change to force a new connection.

## Five faults

The caller sees only a status code, a stable error code, and a request ID. The reason is in the gateway's log, under the same ID. Start there.

| Fault | The caller sees | The gateway logs |
|---|---|---|
| Wrong DNS | 502 at once | `dial tcp 10.77.0.53:9444: connect: connection refused` |
| Expired certificate | 502 at once | `x509: certificate has expired or is not yet valid` |
| Blocked port | 504 after 2 s, the connect limit | `dial tcp 10.77.0.10:9444: i/o timeout` |
| Connections used up | Nothing at all, until the caller gives up | **Nothing** |
| Slow backend | 504 after 1 s, the first-byte limit | `timeout awaiting response headers` |

### 1. Wrong DNS

- **Symptom:** `status 502 after 0.004192 s`. That is fast, so something answered with a refusal.
- **Command:** `dig +noall +answer backend.lab.test`
- **Found:** `backend.lab.test. 1 IN A 10.77.0.53`. That is the DNS server, not the backend.
- **Proof:** `curl --resolve backend.lab.test:9444:10.77.0.10 ...` skips DNS, keeps the name for TLS, and gets `{"status":"ok"}`. Only the record is wrong.
- [Full output](results/2026-12-31-networking/fault-1-wrong-dns.txt)

### 2. Expired certificate

- **Symptom:** 502 at once, but `nc -zv backend.lab.test 9444` says the port is open. So the problem is above TCP.
- **Command:** `openssl s_client -connect backend.lab.test:9444 ... | openssl x509 -noout -subject -dates`
- **Found:** `notAfter=Dec 31 00:00:00 2025 GMT`, a year ago.
- **Proof:** `Verification error: certificate has expired`. The name and the signer are fine.
- [Full output](results/2026-12-31-networking/fault-2-expired-certificate.txt)

### 3. Blocked port

- **Symptom:** `status 504 after 2.018143 s`. Waiting until the limit means that nobody answered, not even to refuse.
- **Commands:** `dig` (right address), `ping` (machine is up), `nc -zv` on two ports, then `tcpdump`.
- **Found:** port 9444 times out, while 9445, where nothing listens, is refused at once. A closed port says no. A firewall that drops packets says nothing.
- **Proof:** the capture shows the same SYN sent again about every second, and no SYN-ACK:

  ```
  10.77.0.20 > 10.77.0.10.9444: Flags [S], seq 4198005452
  10.77.0.20 > 10.77.0.10.9444: Flags [S], seq 4198005452
  10.77.0.20 > 10.77.0.10.9444: Flags [S], seq 4198005452
  ```

  On the backend, `iptables -L INPUT -n -v` shows the `DROP` rule and its packet count.
- [Full output](results/2026-12-31-networking/fault-3-blocked-port.txt)

### 4. Connections used up

- **Symptom:** `status 000 after 8.006656 s`. No answer, and **no log line**, because the gateway never saw the request.
- **Misleading:** `nc -zv 127.0.0.1 8080` succeeds. The kernel completes the TCP handshake by itself and keeps the connection in a queue until the program takes it.
- **Command:** `ss -Htnp state established "( dport = :8080 )"`
- **Found:** 20 open connections, all held by `nc`. The lab's limit is 20 (the default is 10,000, and 256 for each address).
- **Proof:** stop those callers, and the same request gives 200 in about a millisecond.
- **What limits the harm:** the limit for each address, and closing connections that are unused for a minute or send no complete request in time.
- [Full output](results/2026-12-31-networking/fault-4-exhausted-connections.txt)

### 5. Slow backend

- **Symptom:** `status 504 after 1.012816 s`, exactly the route's first-byte limit.
- **Command:** `curl -w` straight to the backend, which splits the time into steps.
- **Proof:** lookup, TCP, and TLS finish in a few milliseconds, and the first byte comes after 3 seconds. `ping` stays under a millisecond. So the network is fine, and the program behind it is slow.
- [Full output](results/2026-12-31-networking/fault-5-slow-backend.txt)

## How to tell them apart

```mermaid
flowchart TD
  A[Request fails] --> B{Is there a log line<br/>with this request?}
  B -->|no| C[ss: connections used up,<br/>or the gateway is down]
  B -->|502 at once| D{dig: right address?}
  D -->|no| E[Wrong DNS]
  D -->|yes| F[openssl s_client:<br/>certificate. nc: closed port]
  B -->|504| G{nc: does the port answer?}
  G -->|no answer| H[Blocked port]
  G -->|yes| I[curl -w: slow backend]
```

## Practise

`make lab-practice` breaks one of the five without saying which. Find it from inside the box, then check with `make lab-reveal`.
