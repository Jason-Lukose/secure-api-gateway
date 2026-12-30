import base64
import hashlib
import hmac
import http.client
import io
import unittest

import support  # noqa: F401  (puts ../src on the path)
from gateway_sdk import WebhookVerificationError, verify_webhook

# The signature below was made with the openssl command line, not with this SDK:
#   printf '%s' "$id.$timestamp.$body" |
#     openssl dgst -sha256 -mac HMAC -macopt hexkey:$KEY_HEX -binary | base64
SECRET = "whsec_c3ludGhldGljLXRlc3Qta2V5LW5vdC1hLXNlY3JldCE="
BODY = (
    '{"id":"evt_vector1","type":"order.shipped","created_at":"2025-12-29T09:20:00Z",'
    '"data":{"order":"o-1","note":"café"}}'
).encode()
NOW = 1767000000
SIGNATURE = "v1,qJS79hNtKunPYZhNr1xu7/nZc1BvThJCzzdHQMWiBs0="
HEADERS = {
    "webhook-id": "evt_vector1",
    "webhook-timestamp": str(NOW),
    "webhook-signature": SIGNATURE,
}


def sign(secret: str, identifier: str, timestamp: str, body: bytes) -> str:
    key = base64.b64decode(secret.removeprefix("whsec_"))
    mac = hmac.new(key, f"{identifier}.{timestamp}.".encode() + body, hashlib.sha256)
    return "v1," + base64.b64encode(mac.digest()).decode()


def signed(
    body: bytes, identifier: str = "evt_vector1", timestamp: str = str(NOW)
) -> dict[str, str]:
    return {
        "webhook-id": identifier,
        "webhook-timestamp": timestamp,
        "webhook-signature": sign(SECRET, identifier, timestamp, body),
    }


OTHER = "whsec_" + base64.b64encode(b"another synthetic key").decode()


class VerifyTest(unittest.TestCase):
    def reason(self, expected: str, body: object = BODY, headers: object = None,
               secrets: object = SECRET, **options: float) -> None:  # fmt: skip
        options.setdefault("now", NOW)
        with self.assertRaises(WebhookVerificationError) as caught:
            verify_webhook(
                body,  # type: ignore[arg-type]
                HEADERS if headers is None else headers,
                secrets,  # type: ignore[arg-type]
                **options,
            )
        self.assertEqual(caught.exception.reason, expected)
        self.assertNotIn(SECRET[6:], str(caught.exception))

    def test_the_openssl_vector(self) -> None:
        for body in (BODY, BODY.decode(), bytearray(BODY), memoryview(BODY)):
            event = verify_webhook(body, HEADERS, SECRET, now=NOW)
            self.assertEqual((event.id, event.type), ("evt_vector1", "order.shipped"))
            self.assertEqual(event.data["note"], "café")

    def test_header_containers_and_case(self) -> None:
        upper = {k.title(): v for k, v in HEADERS.items()}
        parsed = http.client.parse_headers(
            io.BytesIO("".join(f"{k}: {v}\r\n" for k, v in upper.items()).encode() + b"\r\n")
        )
        pairs = list(upper.items())
        as_bytes = [(k.encode(), v.encode()) for k, v in pairs]
        for headers in (upper, parsed, pairs, as_bytes):
            self.assertEqual(verify_webhook(BODY, headers, SECRET, now=NOW).id, "evt_vector1")

    def test_tampering(self) -> None:
        bad = "no_matching_signature"
        self.reason(bad, body=BODY.replace(b"o-1", b"o-2"))
        self.reason(bad, body=BODY + b" ")
        self.reason(bad, headers={**HEADERS, "webhook-id": "evt_other"})
        self.reason(bad, headers={**HEADERS, "webhook-timestamp": str(NOW + 1)})
        self.reason(bad, secrets=OTHER)
        for value in (SIGNATURE[3:], "v2," + SIGNATURE[3:], SIGNATURE[:-2], "v1,é", "v1,"):
            self.reason(bad, headers={**HEADERS, "webhook-signature": value})

    def test_replay_and_future_timestamps(self) -> None:
        verify_webhook(BODY, HEADERS, SECRET, now=NOW + 300)
        verify_webhook(BODY, HEADERS, SECRET, now=NOW - 300)
        self.reason("timestamp_too_old", now=NOW + 301)
        self.reason("timestamp_too_new", now=NOW - 301)
        self.reason("timestamp_too_old", tolerance=0, now=NOW + 1)
        self.reason("timestamp_too_old", now=float("nan"))
        # Without `now`, the real clock is used, and this vector is old by now.
        with self.assertRaises(WebhookVerificationError):
            verify_webhook(BODY, HEADERS, SECRET)

    def test_malformed_timestamps(self) -> None:
        for value in ("1e9", "-1", "1767000000.5", " 1767000000", "१७", "9" * 13):
            self.reason("malformed_timestamp", headers=signed(BODY, timestamp=value))

    def test_rotation(self) -> None:
        both = f"{sign(OTHER, 'evt_vector1', str(NOW), BODY)} {SIGNATURE}"
        headers = {**HEADERS, "webhook-signature": both}
        # The receiver may hold the old secret, the new one, or both.
        for secrets in (SECRET, OTHER, [OTHER, SECRET], (SECRET,)):
            verify_webhook(BODY, headers, secrets, now=NOW)
        verify_webhook(BODY, HEADERS, [OTHER, SECRET], now=NOW)

    def test_missing_and_duplicate_headers(self) -> None:
        for name in HEADERS:
            missing = {k: v for k, v in HEADERS.items() if k != name}
            self.reason("missing_header", headers=missing)
            self.reason("missing_header", headers={**HEADERS, name: ""})
            twice = [*HEADERS.items(), (name.upper(), HEADERS[name])]
            self.reason("duplicate_header", headers=twice)
            self.reason("duplicate_header", headers=dict(twice))
            self.reason("duplicate_header", headers={**HEADERS, name: [HEADERS[name]] * 2})

    def test_one_value_in_a_list_is_accepted(self) -> None:
        verify_webhook(BODY, {k: [v] for k, v in HEADERS.items()}, SECRET, now=NOW)

    def test_configuration_mistakes(self) -> None:
        short = "whsec_c2hvcnQ="  # a key anyone could guess
        for secrets in ([], "", "whsec_", "whsec_!!!", short, SECRET[6:], [SECRET, "nope"]):
            self.reason("invalid_secret", secrets=secrets)
        for tolerance in (-1, float("inf"), float("nan")):
            self.reason("invalid_tolerance", tolerance=tolerance)

    def test_parsed_body_gets_a_helpful_error(self) -> None:
        self.reason("body_not_raw", body={"id": "evt_vector1"})
        with self.assertRaisesRegex(WebhookVerificationError, "raw request body"):
            verify_webhook({}, HEADERS, SECRET)  # type: ignore[arg-type]

    def test_signed_but_wrong_bodies(self) -> None:
        for body in (b"not json", b"[]", b'{"id":"evt_vector1"}', b"\xff"):
            self.reason("malformed_body", body=body, headers=signed(body))
        self.reason("id_mismatch", headers=signed(BODY, identifier="evt_other"))

    def test_signature_is_checked_before_parsing(self) -> None:
        self.reason("no_matching_signature", body=b"not json")


if __name__ == "__main__":
    unittest.main()
