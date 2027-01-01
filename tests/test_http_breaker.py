"""Coupe-circuit par hôte : un hôte injoignable (connexions qui échouent en série)
est déclaré mort après _DEAD_AFTER échecs, et les fetches suivants échouent
immédiatement — sans repayer un timeout de connexion. Empêche qu'un seul hôte mort
gèle le scan pendant des heures en martelant chaque chemin deviné."""
from clearkey import http as httpmod
from clearkey.http import FetchError, Http, Resp


def _http():
    h = Http(timeout=1)
    h._proxied = False
    return h


def test_dead_host_short_circuits_after_threshold():
    h = _http()
    calls = {"n": 0}
    def boom(url, method, follow, headers, data):
        calls["n"] += 1
        raise FetchError("connexion refusée")
    h._fetch_keepalive = boom
    for _ in range(httpmod._DEAD_AFTER):
        try:
            h.fetch("http://dead.test/x")
        except FetchError:
            pass
    assert calls["n"] == httpmod._DEAD_AFTER            # chaque tentative a bien essayé
    # hôte désormais court-circuité : le fetch suivant lève SANS rappeler le réseau
    try:
        h.fetch("http://dead.test/y")
        assert False, "aurait dû lever FetchError"
    except FetchError:
        pass
    assert calls["n"] == httpmod._DEAD_AFTER            # aucun nouvel appel réseau


def test_other_host_not_affected():
    h = _http()
    h._fetch_keepalive = lambda *a: (_ for _ in ()).throw(FetchError("x"))
    for _ in range(httpmod._DEAD_AFTER + 2):
        try:
            h.fetch("http://dead.test/")
        except FetchError:
            pass
    hit = {"n": 0}
    def ok(url, method, follow, headers, data):
        hit["n"] += 1
        return Resp(200, None, b"ok", url)
    h._fetch_keepalive = ok
    r = h.fetch("http://alive.test/")                   # autre hôte : non court-circuité
    assert r.status == 200 and hit["n"] == 1


def test_success_resets_streak():
    h = _http()
    state = {"fail": True}
    def flaky(url, method, follow, headers, data):
        if state["fail"]:
            raise FetchError("x")
        return Resp(200, None, b"ok", url)
    h._fetch_keepalive = flaky
    for _ in range(httpmod._DEAD_AFTER - 1):            # 2 échecs (< seuil)
        try:
            h.fetch("http://h.test/")
        except FetchError:
            pass
    state["fail"] = False
    assert h.fetch("http://h.test/").status == 200      # un succès remet le compteur à zéro
    state["fail"] = True
    for _ in range(httpmod._DEAD_AFTER - 1):            # encore 2 échecs après reset
        try:
            h.fetch("http://h.test/")
        except FetchError:
            pass
    assert "h.test" not in h._dead                      # pas encore mort (seuil non atteint)
