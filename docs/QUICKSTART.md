# Quick start

From nothing to one API call and one verified webhook in under ten minutes, on your own machine.

You need [Go 1.27](https://go.dev/dl/), [Docker](https://docs.docker.com/get-started/get-docker/) running, and Python 3.12 or newer. (For TypeScript, do steps 1 and 2, then see the [sample partner app](../examples/partner-orders/README.md). It needs Node 22 or newer.) Nothing here costs money or leaves your machine.

You will play both sides: **Acme**, a company that has an API, and **a partner** that uses it.

## 1. Start the gateway

```sh
git clone https://github.com/Jason-Lukose/secure-api-gateway
cd secure-api-gateway
make up
make access
```

The first run downloads dependencies. Wait for `Ready`, and leave it running.

## 2. Make an API call

In a second terminal, in the same folder:

```sh
source tmp/partner.env
curl -i -H "Host: $GATEWAY_HOST" -H "X-API-Key: $PARTNER_KEY" "$GATEWAY_URL/orders/echo"
```

`tmp/partner.env` sets four values: the gateway's address (`GATEWAY_URL`), the company's host name (`GATEWAY_HOST`), and an API key for each side (`PARTNER_KEY`, `COMPANY_KEY`).

You get `200` and an `X-Request-Id`. Leave out the key and you get `401`.

`Host` tells the gateway which company's API you want. A real company has its own address, so you would not set it yourself.

## 3. Receive a verified webhook

Save this as `tmp/quickstart.py`:

```python
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from gateway_sdk import GatewayClient, WebhookVerificationError, verify_webhook

url, host = os.environ["GATEWAY_URL"], os.environ["GATEWAY_HOST"]
partner = GatewayClient(url, api_key=os.environ["PARTNER_KEY"], host_header=host)
company = GatewayClient(url, api_key=os.environ["COMPANY_KEY"], host_header=host)


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        try:
            event = verify_webhook(body, self.headers, endpoint.secret)
        except WebhookVerificationError as error:
            print("rejected:", error.reason)
            self.send_response(400)
        else:
            print("verified:", event.type, event.data)
            self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


server = HTTPServer(("127.0.0.1", 0), Receiver)
server.timeout = 15  # give up if nothing arrives

# The partner says where events should go. The secret is shown only now.
endpoint = partner.webhook_endpoints.create(f"http://127.0.0.1:{server.server_port}/hooks")
try:
    # Acme sends the partner an event. The gateway signs and delivers it.
    company.events.publish("partner-1", "order.shipped", {"order": "o-1"})
    server.handle_request()
finally:
    partner.webhook_endpoints.delete(endpoint.id)
```

Run it:

```sh
PYTHONPATH=sdk/python/src python3 tmp/quickstart.py
```

You should see `verified: order.shipped {'order': 'o-1'}`.

`partner-1` is the partner's client ID. The company chose it when it added the partner; the demo did that for you.

## 4. Stop

Press Ctrl-C in the first terminal, then run `make down`. Your data is kept for next time.

## Next

- [The whole API](api/openapi.yaml) and [what may change in it](api/CHANGELOG.md)
- SDKs: [Python](../sdk/python/README.md) and [TypeScript](../sdk/typescript/README.md)

## Before you go live

- Use a public `https` address on port 443 or 8443. The gateway refuses other addresses when you add them. It checks for private addresses each time it connects, and those deliveries fail with `address_not_allowed`. This demo also allows plain `http`, any port, and your own machine.
- Create your endpoint once and keep its secret in a secret store. Load it when your app starts. You can have 10 endpoints: list and delete old ones with the SDK.
- Save each event with its `event.id` in your database, then answer with any 2xx status within 10 seconds, and do slow work afterwards. If that work fails, retry it yourself: once you answer 2xx, we consider the event delivered.
- The same event can arrive twice, and events can arrive out of order. Skip an `event.id` you have already saved.
- We make 8 attempts over about 15 hours, the first retry after about 5 seconds. After that, use replay.
- To change your secret: rotate it, give your app both secrets, and drop the old one when it expires.
- Redirects count as failures.
- `410` turns your endpoint off at once, and so do 20 failures in a row over at least 24 hours. Fix the problem, then enable it again.

## If something goes wrong

| You see | Do this |
|---|---|
| `port 8080 is already in use` | Stop the other program, or run `make down` |
| `Is Postgres up?` | Start Docker, then `make up` |
| `401` | Keys last one hour. Restart `make access`, then `source tmp/partner.env` again |
| No webhook | Look in `tmp/worker.log`; `outcome` says what happened |
