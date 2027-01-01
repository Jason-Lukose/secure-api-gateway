# Demo video script

Length: about 4 minutes (G-17). Jason records it. Status: **not recorded yet.**

## Before recording

1. `make up`, `make console-build`, then `make console` in terminal 1. Keep that window off screen.
2. Save the program from step 3 of the [quick start](QUICKSTART.md) as `tmp/quickstart.py`.
3. In terminal 2: `PS1='$ '`, so that no username shows. Large font. Then `source tmp/partner.env` and `clear`.
4. Sign in to the console as `admin@acme.test`. The made-up password is in `deploy/local/dex.yaml`.

**Never show:** the Audit log page (it contains your Mac username), `tmp/partner.env`, the output of `env`, or a new API key. Turn off notifications.

## Script

| Time | Show | Say |
|---|---|---|
| 0:00 | The README's first paragraph | "You run a company with an API, and a partner wants to use it. Now you must know who is calling, stop one partner from overloading you, and tell partners when something happens. If every team builds that alone, one weak service exposes the rest." |
| 0:30 | The README's request diagram | "This gateway does it in one place. Every request passes these steps, and a route without a rule is refused." |
| 0:55 | Call 1 | "With a key, the partner gets through. This ID also appears in the logs." |
| 1:10 | Call 2 | "Without a key: 401." |
| 1:20 | Call 3 | "The same key at another company: also 401. Companies are kept apart here and again in the database." |
| 1:40 | Call 4 | "Here the caller claims to be someone else. The backend never sees the fake name." |
| 2:05 | Call 5 | "Now events. The company publishes one, the gateway signs and delivers it, and the partner's code checks the signature in one line." |
| 2:35 | Console: Overview, then Routes | "Each company sees its own traffic and manages its own routes. Viewers can look but not change." |
| 3:05 | [NETWORKING.md](NETWORKING.md), the timing table | "I captured one request packet by packet. Two thirds of the first one is the TLS handshake, so the gateway keeps connections open." |
| 3:30 | The README's results and limitations | "On my laptop, all checks together add less than one millisecond for 95 of 100 requests. It has not run in the cloud yet, and the limits I know of are listed here." |
| 3:55 | The repository page | "The code, the threat model, and the tests are public." |

## Commands

```sh
# 1
curl -i -H "Host: api.acme.test" -H "X-API-Key: $PARTNER_KEY" $GATEWAY_URL/orders/ok
# 2
curl -i -H "Host: api.acme.test" $GATEWAY_URL/orders/ok
# 3
curl -i -H "Host: api.globex.test" -H "X-API-Key: $PARTNER_KEY" $GATEWAY_URL/orders/ok
# 4
curl -s -H "Host: api.acme.test" -H "X-API-Key: $PARTNER_KEY" -H "X-Gateway-Client: the-boss" $GATEWAY_URL/orders/echo | grep -io '"x-gateway-client":[^]]*]'
# 5
PYTHONPATH=sdk/python/src python3 tmp/quickstart.py
```

Keys last one hour. If call 1 gives 401, restart `make console` and load `tmp/partner.env` again.

## After recording

Watch it once only to look for names, keys, and notifications. Then put the link in the README.
