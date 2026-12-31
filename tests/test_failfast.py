"""Fail-fast : un hôte dont la racine est injoignable ne doit pas déclencher des
centaines de probes qui timeoutent une à une. On vérifie qu'une seule requête
est tentée (la racine), et qu'un hôte VIVANT (même en 403) reste bien sondé."""
from clearkey import bulk, scan
from clearkey.scan import Options


def test_scan_url_skips_probing_on_dead_host(make_client):
    def route(url, method):
        return None                      # tout échoue → FetchError (hôte mort)

    c = make_client(route)
    findings, errors = scan.scan_url("https://dead.test", c, Options())
    assert findings == []
    assert len(c.calls) == 1             # UNE seule tentative : la racine
    assert any("enrichissement ignoré" in e for e in errors)


def test_host_enrich_skips_on_dead_host(make_client):
    def route(url, method):
        return None

    c = make_client(route)
    f, e = bulk._host_enrich(c, "https://dead.test/", Options(probe_host=True), None)
    assert f == []
    assert len(c.calls) == 1             # pas de probing sur un hôte mort
    assert any("enrichissement ignoré" in x for x in e)


def test_scan_url_still_probes_live_host(make_client):
    # Racine qui RÉPOND (même vide) → l'hôte est vivant → le probing a lieu :
    # on doit voir BEAUCOUP plus d'une requête.
    def route(url, method):
        from tests.conftest import FakeResp
        if url.rstrip("/") == "https://live.test":
            return FakeResp(body=b"<html>ok</html>", url="https://live.test/")
        return None                      # les probes échouent, mais elles sont TENTÉES

    c = make_client(route)
    # deep/wayback/buckets off → test hermétique (tout passe par le faux client).
    scan.scan_url("https://live.test", c,
                  Options(deep=False, do_wayback=False, do_buckets=False))
    assert len(c.calls) > 20             # la racine répond → probing lancé
