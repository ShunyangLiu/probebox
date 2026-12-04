"""Bounded HTTP worker for one host-controlled model request.

HTTPS verification in httpx2 requires the worker host's system CA bundle, including
the model endpoint's issuing CA. Install the OS CA certificates in minimal Linux
environments. ``trust_env=False`` keeps SSL_CERT_FILE and SSL_CERT_DIR overrides disabled.
"""

from __future__ import annotations

import json
import os
import sys

import httpx2

MAX_REQUEST = 2 * 1024 * 1024
MAX_RESPONSE = 1024 * 1024


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
    if len(raw) > MAX_REQUEST:
        return 2
    try:
        request = json.loads(raw)
        url = request["url"]
        payload = request["payload"]
        api_key = os.environ["LLM_API_KEY"]
        if not isinstance(url, str) or not isinstance(payload, dict) or not isinstance(api_key, str):
            raise ValueError
        with (httpx2.Client(timeout=None, trust_env=False, follow_redirects=False) as client,
              client.stream("POST", url, headers={"Authorization": "Bearer " + api_key},
                            json=payload) as response):
            response.raise_for_status()
            chunks: list[bytes] = []
            size = 0
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > MAX_RESPONSE:
                    raise ValueError("response byte limit exceeded")
                chunks.append(chunk)
            body = b"".join(chunks)
        result = json.loads(body)
        output = json.dumps({"ok": True, "data": result}, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        if len(output) > MAX_RESPONSE + 64:
            raise ValueError("response byte limit exceeded")
        sys.stdout.buffer.write(output)
        sys.stdout.buffer.flush()
        return 0
    except Exception as error:
        # Avoid logging request contents, URLs, or credentials into the control protocol.
        output = json.dumps({"ok": False, "error": type(error).__name__}, separators=(",", ":")).encode()
        sys.stdout.buffer.write(output[:256])
        sys.stdout.buffer.flush()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
