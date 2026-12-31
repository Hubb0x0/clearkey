"""Archives de sauvegarde : un 200 ne suffit pas, le corps doit ÊTRE l'archive.
Règle la cause racine n°3 : « valider sur le seul HTTP 200 » → faux positifs."""
from clearkey.sources import Ctx, exposure
from tests.conftest import FakeHttp, FakeResp

ZIP = b"PK\x03\x04" + b"\x00" * 60          # vrais magic bytes ZIP


def _ctx(route, soft404=None):
    return Ctx(root="https://x.test", base_url="https://x.test/", home=None,
               client=FakeHttp(route), soft404=soft404)


def _archives(route, soft404=None):
    _, findings, _ = exposure.collect(_ctx(route, soft404))
    return [f for f in findings if f.rule == "BACKUP_ARCHIVE"]


def test_html_page_for_backup_zip_is_not_flagged():
    # Le site renvoie sa page d'accueil (HTML, 200) pour /backup.zip → faux positif.
    def route(url, method):
        if url.endswith("/backup.zip"):
            return FakeResp(status=200, body=b"<!doctype html><html>accueil</html>",
                            ctype="text/html", url=url)
        return None
    assert _archives(route) == []


def test_real_zip_is_flagged():
    def route(url, method):
        if url.endswith("/backup.zip"):
            return FakeResp(status=200, body=ZIP, ctype="application/zip", url=url)
        return None
    assert any(f.severity == "HIGH" for f in _archives(route))


def test_sql_html_rejected_real_sql_flagged():
    def html_sql(url, method):
        return FakeResp(status=200, body=b"<html>oops</html>", ctype="text/html", url=url) \
            if url.endswith("/dump.sql") else None
    assert _archives(html_sql) == []

    def real_sql(url, method):
        return FakeResp(status=200, body=b"-- MySQL dump\nINSERT INTO users VALUES (1);",
                        ctype="text/plain", url=url) if url.endswith("/dump.sql") else None
    hits = _archives(real_sql)
    assert hits and hits[0].severity == "CRITICAL"


def test_catch_all_host_skips_even_real_zip():
    class AllSoft:
        def matches(self, body):   # hôte passe-partout : tout est la même page
            return True
    def route(url, method):
        if url.endswith("/backup.zip"):
            return FakeResp(status=200, body=ZIP, ctype="application/zip", url=url)
        return None
    assert _archives(route, soft404=AllSoft()) == []
