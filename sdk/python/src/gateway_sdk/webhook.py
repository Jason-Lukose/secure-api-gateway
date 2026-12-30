"""Check that a webhook really came from the gateway."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Iterable, Sequence
from typing import Any

from .errors import GatewayError
from .models import Event

_NAMES = ("webhook-id", "webhook-timestamp", "webhook-signature")
_PREFIX = "whsec_"
_MIN_KEY_BYTES = 16


class WebhookVerificationError(Exception):
    """`reason` is a stable code: invalid_secret, invalid_tolerance, body_not_raw,
    missing_header, duplicate_header, malformed_timestamp, timestamp_too_old,
    timestamp_too_new, no_matching_signature, malformed_body, id_mismatch.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(f"{message} ({reason})")
        self.reason = reason


def verify_webhook(
    body: bytes | bytearray | memoryview | str,
    headers: Any,
    secrets: str | Sequence[str],
    tolerance: float = 300,
    now: float | None = None,
) -> Event:
    """Return the event, or raise WebhookVerificationError.

    `body` is the raw request body. `headers` is a mapping (dict, Flask, Django,
    http.client) or a list of (name, value) pairs. Remember each event `id`: the
    same event can arrive more than once.
    """
    keys = _keys([secrets] if isinstance(secrets, str) else secrets)
    if not (tolerance >= 0 and math.isfinite(tolerance)):
        raise WebhookVerificationError("invalid_tolerance", "tolerance must be 0 or more")
    raw = _raw(body)
    event_id, timestamp, signatures = _headers(headers)

    if not re.fullmatch(r"[0-9]{1,12}", timestamp):
        raise WebhookVerificationError("malformed_timestamp", "timestamp is not Unix seconds")
    current = time.time() if now is None else now
    age = current - int(timestamp)
    if not age <= tolerance:  # written this way so a NaN `now` fails
        raise WebhookVerificationError("timestamp_too_old", "timestamp is too old")
    if not -age <= tolerance:
        raise WebhookVerificationError("timestamp_too_new", "timestamp is in the future")

    try:
        signed = f"{event_id}.{timestamp}.".encode() + raw
        offered = [s[3:].encode() for s in signatures.split(" ") if s.startswith("v1,")]
    except UnicodeError:
        raise WebhookVerificationError("no_matching_signature", "bad header text") from None
    matched = False
    for key in keys:
        expected = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest())
        for signature in offered:
            matched |= hmac.compare_digest(expected, signature)
    if not matched:
        raise WebhookVerificationError("no_matching_signature", "no signature matches")

    # Only now is the body trusted enough to parse.
    try:
        event = Event.parse(json.loads(raw.decode()))
    except (ValueError, RecursionError, GatewayError):
        raise WebhookVerificationError("malformed_body", "body is not an event") from None
    if event.id != event_id:
        raise WebhookVerificationError("id_mismatch", "body id differs from webhook-id")
    return event


def _keys(secrets: Sequence[str]) -> list[bytes]:
    bad = WebhookVerificationError("invalid_secret", "secrets must look like whsec_<base64>")
    keys = []
    for secret in secrets:
        if not isinstance(secret, str) or not secret.startswith(_PREFIX):
            raise bad
        try:
            key = base64.b64decode(secret[len(_PREFIX) :], validate=True)
        except (binascii.Error, ValueError):
            raise bad from None
        if len(key) < _MIN_KEY_BYTES:
            raise bad  # anyone could guess it
        keys.append(key)
    if not keys:
        raise bad
    return keys


def _raw(body: object) -> bytes:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        try:
            return body.encode()
        except UnicodeError:
            raise WebhookVerificationError("malformed_body", "body is not text") from None
    raise WebhookVerificationError(
        "body_not_raw",
        "pass the raw request body as bytes or str, not parsed JSON "
        "(Flask: request.get_data(); Django: request.body)",
    )


def _headers(headers: Any) -> tuple[str, str, str]:
    pairs: Iterable[Any] = headers.items() if hasattr(headers, "items") else headers
    found: dict[str, str] = {}
    for name, value in pairs:
        if isinstance(name, bytes):
            name = name.decode("latin-1")
        name = name.lower()
        if name not in _NAMES:
            continue
        if isinstance(value, (list, tuple)) and len(value) == 1:
            value = value[0]  # some frameworks give a list of values for each name
        if isinstance(value, bytes):
            value = value.decode("latin-1")
        if name in found or not isinstance(value, str):
            raise WebhookVerificationError("duplicate_header", f"more than one {name}")
        found[name] = value
    for name in _NAMES:
        if not found.get(name):
            raise WebhookVerificationError("missing_header", f"missing {name}")
    return found["webhook-id"], found["webhook-timestamp"], found["webhook-signature"]
