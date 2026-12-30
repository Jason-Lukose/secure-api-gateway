"""Run every Python snippet in the README against the fake server."""

import contextlib
import io
import os
import re
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from support import API_KEY, DELIVERY, ENDPOINT, PUBLISHED, Reply, ServerTest, error
from test_webhook import SECRET, sign

README = Path(__file__).resolve().parents[1] / "README.md"


class ReadmeTest(ServerTest):
    def test_snippets_run(self) -> None:
        call, manage, receive = re.findall(r"```python\n(.*?)```", README.read_text(), re.DOTALL)
        self.reply(
            Reply(200, {"orders": []}),
            Reply(202, PUBLISHED),
            Reply(201, {**ENDPOINT, "secret": SECRET}),
            Reply(200, {"data": [DELIVERY], "next_cursor": None}),
            Reply(202, DELIVERY),
            error(404, "not_found"),
        )
        environment = {
            "GATEWAY_URL": self.server.url,
            "GATEWAY_API_KEY": API_KEY,
            "WEBHOOK_SECRET": SECRET,
        }
        names: dict[str, Any] = {}
        output = io.StringIO()
        with mock.patch.dict(os.environ, environment), contextlib.redirect_stdout(output):
            for snippet in (call, manage, receive):
                exec(compile(snippet, str(README), "exec"), names)
            body = b'{"id":"evt_1","type":"a","created_at":"2026-01-01T00:00:00Z","data":{}}'
            stamp = str(int(time.time()))
            headers = {
                "webhook-id": "evt_1",
                "webhook-timestamp": stamp,
                "webhook-signature": sign(SECRET, "evt_1", stamp, body),
            }
            self.assertEqual(names["handle"](body, headers), 204)
            self.assertEqual(names["handle"](body + b" ", headers), 400)
        self.assertEqual(self.server.replies, [])
        self.assertIn("not_found req_body", output.getvalue())


if __name__ == "__main__":
    unittest.main()
