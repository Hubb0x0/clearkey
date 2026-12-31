"""Dédoublonnage au niveau du fetch (cause racine n°1) : un corps identique vu
sur N URL d'un même hôte n'est scanné qu'UNE fois — pas de gonflage, et gain de
perf. Set de hash de corps par hôte."""
from clearkey import bulk
from tests.conftest import FakeHttp, FakeResp

SECRET_BODY = b'smtp_password = "Zx9Qw3Er7Tn2Lp5V"'   # identifiant détectable (config)


def test_repeated_body_scanned_once():
    def route(url, method):
        return FakeResp(status=200, body=SECRET_BODY, ctype="text/plain", url=url)
    c = FakeHttp(route)
    seen = set()
    f1, _ = bulk._scan_page(c, "https://x.test/a", None, soft=None, seen=seen)
    f2, _ = bulk._scan_page(c, "https://x.test/b", None, soft=None, seen=seen)
    assert f1                      # 1re page : scannée
    assert f2 == []                # 2e page, corps identique : ignorée
    assert len(seen) == 1


def test_distinct_bodies_both_scanned():
    def route(url, method):
        # corps différent par URL (dernière lettre variable)
        body = b'smtp_password = "Zx9Qw3Er7Tn2Lp' + url[-1:].encode() + b'"'
        return FakeResp(status=200, body=body, ctype="text/plain", url=url)
    c = FakeHttp(route)
    seen = set()
    f1, _ = bulk._scan_page(c, "https://x.test/a", None, soft=None, seen=seen)
    f2, _ = bulk._scan_page(c, "https://x.test/b", None, soft=None, seen=seen)
    assert f1 and f2               # corps distincts : les deux scannés
    assert len(seen) == 2


def test_no_seen_set_means_no_dedup():
    # Rétro-compatibilité : sans set `seen`, aucun dédup (comportement inchangé).
    def route(url, method):
        return FakeResp(status=200, body=SECRET_BODY, ctype="text/plain", url=url)
    c = FakeHttp(route)
    f1, _ = bulk._scan_page(c, "https://x.test/a", None, soft=None)
    f2, _ = bulk._scan_page(c, "https://x.test/b", None, soft=None)
    assert f1 and f2
