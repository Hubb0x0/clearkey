"""Crawl profond : une page répétée à l'identique (même corps) n'est retenue
qu'une fois — dédup par hash de corps, comme en mode --pages."""
from clearkey.sources import Ctx, pages as pages_mod
from tests.conftest import FakeHttp, FakeResp

HOME = b'<html><a href="/a">a</a> <a href="/b">b</a></html>'
SAME = b'<html><body>page identique</body></html>'


def _ctx(route):
    return Ctx(root="https://x.test", base_url="https://x.test/",
               home=FakeResp(200, HOME, "text/html", "https://x.test/"),
               client=FakeHttp(route), deep=True)


def test_identical_crawled_pages_kept_once():
    def route(url, method):
        if url.endswith(("/a", "/b")):
            return FakeResp(200, SAME, "text/html", url)
        return None
    pages, _scripts, _errors = pages_mod._crawl(_ctx(route))
    assert len(pages) == 2                 # accueil + 1 (/a) ; /b (corps identique) dédupliqué


def test_distinct_crawled_pages_all_kept():
    def route(url, method):
        body = b"<html><body>" + url[-1:].encode() + b"</body></html>"
        return FakeResp(200, body, "text/html", url) if url.endswith(("/a", "/b")) else None
    pages, _scripts, _errors = pages_mod._crawl(_ctx(route))
    assert len(pages) == 3                 # accueil + /a + /b (corps distincts)
