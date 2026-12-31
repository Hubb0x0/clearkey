"""Calibration soft-404 par hôte : un site qui renvoie 200 + une page générique
pour tout chemin ne doit plus produire un faux positif par URL."""
from clearkey import bulk, calibrate
from tests.conftest import FakeResp


def test_calibrate_detects_catchall(make_client):
    c = make_client(lambda url, method: FakeResp(body=b"<html>GENERIC APP SHELL</html>", url=url))
    s = calibrate.calibrate(c, "https://spa.test")
    assert s is not None
    assert s.matches(b"<html>GENERIC APP SHELL</html>")                 # identique → écartée
    assert not s.matches(b"contenu reel totalement different, assez long pour differer")


def test_calibrate_none_on_real_404(make_client):
    c = make_client(lambda url, method: FakeResp(status=404, body=b"nope", url=url))
    assert calibrate.calibrate(c, "https://ok.test") is None


def test_scan_page_skips_catchall(make_client):
    # Page passe-partout contenant un pseudo-secret → ne doit PAS être scannée.
    shell = b'<html>app password="s3cr3tvalue1234" shell</html>'
    c = make_client(lambda url, method: FakeResp(body=shell, url=url))
    soft = calibrate.calibrate(c, "https://spa.test")
    f, e = bulk._scan_page(c, "https://spa.test/whatever", None, soft=soft)
    assert f == []


def test_scan_page_scans_distinct_page(make_client):
    # Contrôle : une page DISTINCTE de la baseline reste scannée normalement.
    def route(url, method):
        if "clearkey" in url:                           # sondes de calibration
            return FakeResp(body=b"<html>GENERIC SHELL</html>", url=url)
        return FakeResp(body=b'token = "s3cr3tvalue1234ABCD"', ctype="text/plain", url=url)
    c = make_client(route)
    soft = calibrate.calibrate(c, "https://site.test")
    f, e = bulk._scan_page(c, "https://site.test/app.conf", None, soft=soft)
    assert any(getattr(x, "rule", None) == "PLAINTEXT_CREDENTIAL" for x in f)
