# Secure API Gateway SDK for Python

Call a company's API behind the gateway, manage webhooks, and check the
webhooks you receive. Python 3.12 or newer. No dependencies.

It is not published. From the repository root:

```sh
pip install ./sdk/python
```

## Call an API

`base_url` is the company's API host. Plain `http` works only for `localhost`,
`127.0.0.1` and `::1`.

```python
import os

from gateway_sdk import GatewayClient, NotFoundError

with GatewayClient(os.environ["GATEWAY_URL"], api_key=os.environ["GATEWAY_API_KEY"]) as client:
    response = client.request("GET", "/orders", query={"limit": 5})
    print(response.status, response.data, response.request_id)
```

Use `access_token=` instead of `api_key=` for a token, either a string or a
function that returns one. Tokens do not work for the webhook calls below.

Against the local demo, pass `host_header`, because the gateway picks the company
by host name: `GatewayClient("http://127.0.0.1:8080", api_key=key,
host_header="api.acme.test")`.

## Publish events and manage webhooks

```python
with GatewayClient(os.environ["GATEWAY_URL"], api_key=os.environ["GATEWAY_API_KEY"]) as client:
    client.events.publish("partner-1", "order.shipped", {"order": "o-1"}, "order-o-1-shipped")

    endpoint = client.webhook_endpoints.create("https://hooks.partner.example/in")
    secret = endpoint.secret  # shown only this once: store it safely

    for delivery in client.deliveries.iterate(state="failed"):
        client.deliveries.replay(delivery.id)

    try:
        client.webhook_endpoints.get("ep_missing")
    except NotFoundError as error:
        print(error.code, error.request_id)
```

Also: `webhook_endpoints.get`, `list`, `iterate`, `delete`, `enable`, `disable`,
`rotate_secret`, and `deliveries.list`, `get`.

The gateway remembers an idempotency key for 30 days.

## Receive webhooks

Pass the raw body, before any JSON parsing.

```python
from gateway_sdk import WebhookVerificationError, verify_webhook


def handle(body: bytes, headers: dict[str, str]) -> int:
    try:
        event = verify_webhook(body, headers, os.environ["WEBHOOK_SECRET"])
    except WebhookVerificationError as error:
        print("rejected:", error.reason)
        return 400
    print(event.id, event.type)  # skip an id you have already handled
    return 204
```

While rotating, pass a list: `[new_secret, old_secret]`.

## What to expect

- **Retries** (default 2 more): only `GET`, `HEAD`, `OPTIONS`, requests with
  an idempotency key, and `webhook_endpoints.delete`, after a connection error,
  a timeout, 429, 502, 503 or 504. A repeated delete answers 404, so `delete`
  treats `not_found` as success if an earlier try may have run.
- **Waiting**: random backoff up to 8 s. `Retry-After` is obeyed up to 30 s;
  a longer one raises at once, with `retry_after` set.
- **Timeout**: `timeout` (10 s) limits each whole attempt. With retries, a call
  can take several times that.
- **Redirects** are never followed, so your key stays on your host.
- **Responses** over 10 MiB raise (`max_response_bytes`).
- **Errors** are all `GatewayError`, with `status`, `code`, `message`,
  `request_id`, and `data` (the error body, parsed or as text; check it before logging it).
  Depend on `code`, not `message`. Invalid arguments raise
  `ValueError`.
- **Early refusal**: if the server answers (say 413) and closes while you are
  still sending, you get that error. Some systems drop the answer when the
  connection resets; then it is a `GatewayConnectionError`.
- **Connections** are new for each request, and proxy settings are ignored.
- **Threads** can share one client. A token function must be thread-safe.

## Develop

From the repository root, with nothing installed:

```sh
python -m unittest discover -s sdk/python/tests
make -C sdk/python check   # tests, mypy --strict, ruff (needs uv)
```
