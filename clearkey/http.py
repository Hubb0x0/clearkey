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
# Coupe-circuit : après autant d'échecs de connexion CONSÉCUTIFS sur un même hôte,
# on le déclare injoignable et on cesse de le sonder. Sans ça, un hôte qui droppe
# le SYN fait repayer un timeout de connexion à CHACUN des centaines de chemins
# devinés (--thorough) → un seul hôte mort gèle le scan pendant des heures.
_DEAD_AFTER = 3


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
                 observer=None):
        self.timeout = timeout
        self.delay = delay
        self._observer = observer   # callable(resp) appelé à chaque réponse (carte de recon)
        self._ctx = context or ssl.create_default_context()
        self._conns: dict = {}                      # (scheme, host, port) -> connexion
        self._failstreak: dict = {}                 # hôte -> échecs de connexion consécutifs
        self._dead: set = set()                     # hôtes court-circuités (injoignables)
        self._proxied = bool(urllib.request.getproxies())
        proxy = urllib.request.ProxyHandler()
        https = urllib.request.HTTPSHandler(context=context) if context \
            else urllib.request.HTTPSHandler()
        self._follow = urllib.request.build_opener(proxy, https)
        self._noredir = urllib.request.build_opener(proxy, _NoRedirect, https)

    # --- keep-alive ---------------------------------------------------------
    def _conn_for(self, scheme, host, port):
        key = (scheme, host, port)
        c = self._conns.get(key)
        reused = c is not None                      # connexion déjà ouverte (keep-alive)
        if c is None:
            if scheme == "https":
                c = http.client.HTTPSConnection(host, port or 443,
                                                timeout=self.timeout, context=self._ctx)
            else:
                c = http.client.HTTPConnection(host, port or 80, timeout=self.timeout)
            self._conns[key] = c
        return c, reused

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
        h = {"User-Agent": UA, "Accept": "*/*", "Connection": "keep-alive"}
        h.update(headers or {})
        status = body = respheaders = loc = None
        for attempt in (1, 2):                      # une connexion réutilisée peut être morte
            conn, reused = self._conn_for(scheme, host, port)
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
                # On ne réessaie QUE si la connexion réutilisée (keep-alive) était
                # peut-être morte côté serveur. Un échec sur une connexion NEUVE
                # (hôte qui ne répond pas au connect) ne se réessaie pas : repayer
                # un timeout de connexion entier ne sert à rien.
                if attempt == 2 or not reused:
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

    def fetch(self, url: str, method: str = "GET", follow: bool = True,
              headers: dict | None = None, data: bytes | None = None) -> Resp:
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        # Coupe-circuit : hôte déjà constaté injoignable (échecs de connexion en
        # série) → on échoue tout de suite, sans retenter une connexion. Évite qu'un
        # seul hôte mort fasse repayer un timeout à chaque chemin deviné restant.
        if host in self._dead:
            raise FetchError("hôte court-circuité (injoignable : échecs de connexion répétés)")
        if self.delay:
            time.sleep(self.delay)
        try:
            if self._proxied:                       # proxy configuré : voie urllib
                resp = self._fetch_urllib(url, method, follow, headers, data)
            else:
                try:
                    resp = self._fetch_keepalive(url, method, follow, headers, data)
                except FetchError:
                    raise
                except Exception as e:              # garde-fou : jamais casser un scan
                    raise FetchError(str(e))
        except FetchError:
            n = self._failstreak.get(host, 0) + 1
            self._failstreak[host] = n
            if n >= _DEAD_AFTER:
                self._dead.add(host)                # hôte déclaré injoignable
            raise
        self._failstreak.pop(host, None)            # succès : la série d'échecs repart de zéro
        if self._observer is not None:              # carte de recon : enregistre la réponse
            try:
                self._observer(resp)
            except Exception:
                pass                                # l'observateur ne casse jamais un fetch
        return resp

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
