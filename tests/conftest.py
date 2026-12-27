"""Faux client HTTP : aucune requête réseau dans les tests."""
import email

import pytest


class FakeResp:
    def __init__(self, status=200, body=b"", ctype="text/html", url="", headers=None):
        self.status = status
        self.body = body if isinstance(body, bytes) else body.encode()
        self.url = url
        msg = email.message.Message()
        msg["Content-Type"] = ctype
        for k, v in (headers or {}).items():
            msg[k] = v
        self.msg = msg

    @property
    def ctype(self):
        return self.msg.get("Content-Type", "")

    def header(self, name):
        return self.msg.get(name, "")


class FakeHttp:
    """route : callable(url, method) -> FakeResp | None (None => FetchError 'not found')."""
    def __init__(self, route):
        self.route = route
        self.calls = []

    def fetch(self, url, method="GET", follow=True, headers=None, data=None):
        from clearkey.http import FetchError
        self.calls.append((url, method))
        resp = self.route(url, method)
        if resp is None:
            raise FetchError("not found")
        resp.url = resp.url or url
        return resp


@pytest.fixture
def make_client():
    def _make(route):
        return FakeHttp(route)
    return _make
