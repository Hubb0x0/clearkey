"""Client HTTP lecture seule (repris de InfraGuard web.py).

GET/HEAD uniquement, sur du contenu déjà public. Un hôte est traité
séquentiellement ; les hôtes différents en parallèle (voir scan.py).
"""
from __future__ import annotations

import http.client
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

# UA navigateurs réalistes pour --random-user-agent (un seul choisi par run, pour
# que TOUT le trafic clearkey ait l'air du même navigateur).
UA_POOL = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like "
    "Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, "
    "like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
)


def effective_ua(opts) -> str:
    """UA à utiliser partout (cœur + Nuclei + WPScan) : --user-agent fixe, sinon
    un UA aléatoire si --random-user-agent, sinon l'UA clearkey par défaut."""
    import random
    ua = getattr(opts, "user_agent", "") or ""
    if ua:
        return ua
    if getattr(opts, "random_user_agent", False):
        return random.choice(UA_POOL)
    return UA


def parse_headers(items) -> dict:
    """["K: V", …] -> {"K": "V"}. Une entrée sans ':' est ignorée."""
    out: dict = {}
    for item in items or ():
        if ":" in item:
            k, v = item.split(":", 1)
            k = k.strip()
            if k:
                out[k] = v.strip()
    return out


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
    """Client HTTP par hôte avec RÉUTILISATION de connexion (keep-alive) : la
    connexion TCP+TLS reste ouverte entre les pages d'un même hôte, ce qui évite
    une poignée de main TLS par page — décisif sur un site à des milliers de
    pages. Repli automatique sur urllib si un proxy est configuré (on ne gère pas
    le tunnel proxy à la main). Un hôte étant traité séquentiellement par un seul
    thread, la connexion n'est jamais utilisée en parallèle."""

    def __init__(self, timeout: int = 15, context=None, delay: float = 0.0,
                 ua: str | None = None, headers: dict | None = None,
                 cookie: str = "", proxy: str = ""):
        self.timeout = timeout
        self.delay = delay
        self._ctx = context or ssl.create_default_context()
        self._conns: dict = {}                      # (scheme, host, port) -> connexion
        # En-têtes de base envoyés sur CHAQUE requête (keep-alive et urllib) :
        # UA effectif, en-têtes personnalisés, cookie. Un en-tête passé à fetch()
        # les complète/surcharge.
        self._base: dict = {"User-Agent": ua or UA, "Accept": "*/*"}
        self._base.update(headers or {})
        if cookie:
            self._base["Cookie"] = cookie
        # Proxy explicite -> voie urllib (on ne gère pas le tunnel en keep-alive).
        if proxy:
            self._proxied = True
            phandler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        else:
            self._proxied = bool(urllib.request.getproxies())
            phandler = urllib.request.ProxyHandler()
        https = urllib.request.HTTPSHandler(context=self._ctx)
        self._follow = urllib.request.build_opener(phandler, https)
        self._noredir = urllib.request.build_opener(phandler, _NoRedirect, https)

    @classmethod
    def from_opts(cls, opts):
        """Fabrique un client depuis les Options : UA effectif, en-têtes/cookie,
        proxy, TLS (--insecure), et délai (--throttle > --stealth > --delay)."""
        throttle = getattr(opts, "throttle", 0) or 0
        if throttle:
            delay = throttle / 1000.0
        elif getattr(opts, "stealth", False):
            delay = 1.0
        else:
            delay = getattr(opts, "delay", 0.0)
        ctx = None
        if getattr(opts, "insecure", False):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return cls(timeout=getattr(opts, "timeout", 15), context=ctx, delay=delay,
                   ua=effective_ua(opts),
                   headers=parse_headers(getattr(opts, "headers", None)),
                   cookie=getattr(opts, "cookie", "") or "",
                   proxy=getattr(opts, "proxy", "") or "")

    # --- keep-alive ---------------------------------------------------------
    def _conn_for(self, scheme, host, port):
        key = (scheme, host, port)
        c = self._conns.get(key)
        if c is None:
            if scheme == "https":
                c = http.client.HTTPSConnection(host, port or 443,
                                                timeout=self.timeout, context=self._ctx)
            else:
                c = http.client.HTTPConnection(host, port or 80, timeout=self.timeout)
            self._conns[key] = c
        return c

    def _drop(self, scheme, host, port):
        c = self._conns.pop((scheme, host, port), None)
        if c is not None:
            try:
                c.close()
            except Exception:
                pass

    def _fetch_keepalive(self, url, method, follow, headers, data, redirects=5) -> Resp:
        u = urlsplit(url)
        scheme, host, port = u.scheme, u.hostname, u.port
        path = urlunsplit(("", "", u.path or "/", u.query, "")) or "/"
        h = dict(self._base)
        h["Connection"] = "keep-alive"
        h.update(headers or {})
        status = body = respheaders = loc = None
        for attempt in (1, 2):                      # une connexion réutilisée peut être morte
            conn = self._conn_for(scheme, host, port)
            try:
                conn.request(method, path, body=data, headers=h)
                r = conn.getresponse()
                status, respheaders, loc = r.status, r.headers, r.getheader("Location")
                body = b"" if method == "HEAD" else r.read(BODY_CAP)
                # Lecture plafonnée : s'il reste du corps non lu, la connexion ne
                # peut pas être réutilisée proprement → on la ferme.
                if method != "HEAD" and len(body) >= BODY_CAP:
                    self._drop(scheme, host, port)
                break
            except (http.client.HTTPException, ssl.SSLError, OSError) as e:
                self._drop(scheme, host, port)
                if attempt == 2:
                    raise FetchError(str(e))
        if follow and status in (301, 302, 303, 307, 308) and loc and redirects > 0:
            nxt = urljoin(url, loc)
            nmethod = "GET" if status in (301, 302, 303) else method
            ndata = None if status in (301, 302, 303) else data
            return self._fetch_keepalive(nxt, nmethod, follow, headers, ndata, redirects - 1)
        return Resp(status, respheaders, body, url)

    # --- repli urllib (proxy) ----------------------------------------------
    def _fetch_urllib(self, url, method, follow, headers, data) -> Resp:
        opener = self._follow if follow else self._noredir
        h = dict(self._base)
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

    def fetch(self, url: str, method: str = "GET", follow: bool = True,
              headers: dict | None = None, data: bytes | None = None) -> Resp:
        if self.delay:
            time.sleep(self.delay)
        if self._proxied:                           # proxy configuré : voie urllib
            return self._fetch_urllib(url, method, follow, headers, data)
        try:
            return self._fetch_keepalive(url, method, follow, headers, data)
        except FetchError:
            raise
        except Exception as e:                      # garde-fou : jamais casser un scan
            raise FetchError(str(e))

    def close(self):
        for key in list(self._conns):
            self._drop(*key)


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
