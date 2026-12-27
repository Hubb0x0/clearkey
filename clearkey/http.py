"""Client HTTP lecture seule (repris de InfraGuard web.py).

GET/HEAD uniquement, sur du contenu déjà public. Un hôte est traité
séquentiellement ; les hôtes différents en parallèle (voir scan.py).
"""
from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

from .model import ClearkeyError

UA = "clearkey/0.1 (audit de secrets, lecture seule)"
BODY_CAP = 2_000_000
SCRIPT_CAP = 1_000_000


class FetchError(Exception):
    pass


@dataclass
class Resp:
    status: int
    msg: object
    body: bytes
    url: str

    @property
    def ctype(self) -> str:
        return self.msg.get("Content-Type", "") if self.msg else ""

    def header(self, name: str) -> str:
        return self.msg.get(name, "") if self.msg else ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Http:
    def __init__(self, timeout: int = 15, context=None, delay: float = 0.0):
        self.timeout = timeout
        self.delay = delay
        proxy = urllib.request.ProxyHandler()
        https = urllib.request.HTTPSHandler(context=context) if context \
            else urllib.request.HTTPSHandler()
        self._follow = urllib.request.build_opener(proxy, https)
        self._noredir = urllib.request.build_opener(proxy, _NoRedirect, https)

    def fetch(self, url: str, method: str = "GET", follow: bool = True,
              headers: dict | None = None, data: bytes | None = None) -> Resp:
        if self.delay:
            time.sleep(self.delay)
        opener = self._follow if follow else self._noredir
        h = {"User-Agent": UA, "Accept": "*/*"}
        h.update(headers or {})
        req = urllib.request.Request(url, method=method, headers=h, data=data)
        try:
            r = opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            body = b"" if method == "HEAD" else e.read(BODY_CAP)
            return Resp(e.code, e.headers, body, e.url)
        except (urllib.error.URLError, ssl.SSLError, OSError) as e:
            raise FetchError(str(getattr(e, "reason", e)))
        body = b"" if method == "HEAD" else r.read(BODY_CAP)
        return Resp(getattr(r, "status", r.getcode()), r.headers, body, r.url)


def normalize(raw: str) -> str:
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    u = urlsplit(raw)
    host = u.hostname or ""
    if u.scheme not in ("http", "https") or "." not in host \
            or not re.fullmatch(r"[a-z0-9.-]+", host, re.I):
        raise ClearkeyError(f"URL invalide : {raw!r}")
    return urlunsplit((u.scheme, u.netloc, u.path or "/", u.query, ""))


def host_of(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def same_host(url: str, host: str) -> bool:
    try:
        return urlsplit(url).hostname == host
    except ValueError:
        return False


def root_of(url: str) -> str:
    u = urlsplit(url)
    return urlunsplit((u.scheme, u.netloc, "", "", ""))


def join(base: str, ref: str) -> str:
    return urljoin(base, ref)
