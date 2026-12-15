"""Minimal client for the authenticated management HTTP API used by tests.

Management is only reachable through this API (the WebUI uses the same
routes). Every helper opens one connection per request so tests observe the
server's own connection limits and rate limiting.
"""
from __future__ import annotations

import http.client
import json
import ssl
import uuid
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Response:
    status: int
    body: bytes
    headers: http.client.HTTPMessage

    def json(self):
        return json.loads(self.body)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


@dataclass
class Endpoint:
    """A local plaintext (`ca_file=None`) or remote TLS management endpoint."""

    host: str
    port: int
    ca_file: Path | None = None
    server_hostname: str = "localhost"
    timeout: float = 15.0

    def request(
        self,
        method: str,
        path: str,
        token: str | None,
        body=None,
        key: str | None = None,
    ) -> Response:
        headers = {"Host": self.server_hostname, "Connection": "close"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        payload = None
        if method != "GET":
            payload = (
                body if isinstance(body, (bytes, str)) else json.dumps(
                    {} if body is None else body, separators=(",", ":")
                )
            )
            if isinstance(payload, str):
                payload = payload.encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = key or uuid.uuid4().hex
        if self.ca_file is None:
            connection = http.client.HTTPConnection(
                self.host, self.port, timeout=self.timeout
            )
        else:
            context = ssl.create_default_context(cafile=str(self.ca_file))
            connection = _PinnedHttpsConnection(
                self.host,
                self.port,
                self.server_hostname,
                context,
                self.timeout,
            )
        try:
            connection.request(method, path, payload, headers)
            response = connection.getresponse()
            return Response(response.status, response.read(), response.headers)
        finally:
            connection.close()


class _PinnedHttpsConnection(http.client.HTTPSConnection):
    """Connect to an address while verifying a different certificate name."""

    def __init__(self, host, port, server_hostname, context, timeout):
        super().__init__(host, port, timeout=timeout, context=context)
        self._server_hostname = server_hostname
        self._context = context

    def connect(self):
        http.client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(
            self.sock, server_hostname=self._server_hostname
        )


class Client:
    """One administrator token bound to one endpoint."""

    def __init__(self, endpoint: Endpoint, token: str):
        self.endpoint = endpoint
        self.token = token

    def raw(self, method: str, path: str, body=None, key=None) -> Response:
        if not path.startswith("/"):
            path = "/admin/v1/" + path
        return self.endpoint.request(method, path, self.token, body, key)

    def get(self, path: str, expect: int = 200) -> Response:
        response = self.raw("GET", path)
        _expect(response, expect, "GET", path)
        return response

    def post(self, path: str, body=None, key=None, expect=None) -> Response:
        response = self.raw("POST", path, body, key)
        _expect(response, expect, "POST", path)
        return response


def _expect(response: Response, expect, method: str, path: str) -> None:
    if expect is None:
        allowed = tuple(range(200, 300))
    else:
        allowed = (expect,) if isinstance(expect, int) else tuple(expect)
    if response.status not in allowed:
        raise AssertionError(
            f"{method} {path}: unexpected status {response.status}: "
            f"{response.text[:400]}"
        )
