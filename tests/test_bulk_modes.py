"""Modes grande échelle : dédupe par hôte, liste de pages (threads + async).
Tout est mocké — aucune requête réseau."""
from clearkey import bulk
from clearkey.scan import Options
from tests.conftest import FakeResp, FakeHttp

SECRET = "SG.AbCdEfGh12345678.ZzYyXxWw0011223344556677889900aabbCCddEE"


def _route(url, method):
    # Chemins bidons de la calibration soft-404 : un vrai serveur renvoie 404
    # (sinon l'hôte serait, à juste titre, vu comme un catch-all).
    if "clearkey" in url:
        return FakeResp(status=404, body=b"not found", url=url)
    # chaque page porte un secret SendGrid dans un petit JSON
    body = b'{"SENDGRID_API_KEY":"' + SECRET.encode() + b'"}'
    return FakeResp(body=body, ctype="application/json", url=url)


# --- dédupe par hôte --------------------------------------------------------
def test_hosts_dedupes_to_roots():
    urls = ["http://a.com/x", "http://a.com/y", "https://b.org/1",
            "https://b.org/2", "http://a.com/z"]
    assert bulk.hosts(urls) == ["http://a.com", "https://b.org"]


def test_group_by_host_preserves_pages():
    urls = ["http://a.com/x", "http://b.org/1", "http://a.com/y"]
    g = bulk.group_by_host(urls)
    assert list(g) == ["a.com", "b.org"]
    assert g["a.com"] == ["http://a.com/x", "http://a.com/y"]


# --- mode liste de pages (threads) ------------------------------------------
def test_scan_pages_threads_fetches_each_once_no_crawl():
    client = FakeHttp(_route)
    urls = ["http://a.com/1", "http://a.com/2", "http://b.org/x"]
    opts = Options(workers=4)
    findings, errors, _ = bulk.scan_pages(urls, opts, reveal=[], client_factory=lambda: client)
    # exactement 3 fetches de pages (une par URL), aucun chemin deviné en plus
    # (ordre indépendant ; hors sondes de calibration soft-404)
    assert sorted(u for u, _m in client.calls if "clearkey" not in u) == sorted(urls)
    assert any(f.rule == "SMTP_CREDENTIAL" for f in findings)
    # aucune valeur de secret dans les findings
    assert all(SECRET not in f.title and SECRET not in f.source for f in findings)


def test_scan_pages_progress_events():
    client = FakeHttp(_route)
    events = []
    bulk.scan_pages(["http://a.com/1", "http://a.com/2"], Options(workers=2),
                    reveal=[], progress=events.append, client_factory=lambda: client)
    kinds = [e["kind"] for e in events]
    assert "host_start" in kinds and "host_done" in kinds
    done = [e for e in events if e["kind"] == "host_done"][0]
    assert done["host"] == "a.com" and done["pages"] == 2


# --- mode liste de pages (async) --------------------------------------------
def test_scan_pages_async_same_results_as_threads():
    c1, c2 = FakeHttp(_route), FakeHttp(_route)
    urls = ["http://a.com/1", "http://a.com/2", "http://b.org/x"]
    f_thr, _, _ = bulk.scan_pages(urls, Options(workers=4), reveal=[], client_factory=lambda: c1)
    f_asy, _, _ = bulk.scan_pages_async(urls, Options(workers=4), reveal=[], client_factory=lambda: c2)
    assert {f.rule for f in f_thr} == {f.rule for f in f_asy}
    # chaque URL fetchée une fois (hors sondes de calibration ; hôtes en parallèle)
    assert sorted(u for u, _m in c2.calls if "clearkey" not in u) == sorted(urls)


# --- auto-dimensionnement des workers (optimisation du temps) ----------------
from argparse import Namespace
from clearkey import cli


def test_auto_workers_scales_to_host_count():
    urls = [f"https://h{i}.test/p{j}" for i in range(30) for j in range(5)]  # 30 hôtes
    a = Namespace(workers=None, pages=True, by_host=False)
    assert cli._auto_workers(a, urls) == 30


def test_auto_workers_is_capped():
    urls = [f"https://h{i}.test/" for i in range(250)]
    a = Namespace(workers=None, pages=True, by_host=False)
    assert cli._auto_workers(a, urls) == cli.AUTO_WORKERS_CAP


def test_auto_workers_respects_explicit_value():
    a = Namespace(workers=7, pages=True, by_host=False)
    assert cli._auto_workers(a, ["https://x.test/"]) == 7


# --- rapport au fil de l'eau (checkpoint) ------------------------------------
def test_checkpoint_called_per_host_with_growing_findings():
    client = FakeHttp(_route)
    urls = ["http://a.com/1", "http://a.com/2", "http://b.org/x", "http://c.net/9"]
    snaps = []
    bulk.scan_pages(urls, Options(workers=1), reveal=[],
                    client_factory=lambda: client, checkpoint=lambda fs: snaps.append(len(fs)))
    assert len(snaps) == 3                      # un checkpoint par hôte (a, b, c)
    assert snaps == sorted(snaps) and snaps[-1] >= snaps[0]   # findings qui croissent
    # a.com/1 et a.com/2 renvoient le MÊME corps → dédupliqués (1 par hôte, pas par page).
    assert snaps[-1] >= 3                        # au moins une trouvaille par hôte


def test_checkpoint_async_called_per_host():
    client = FakeHttp(_route)
    urls = ["http://a.com/1", "http://b.org/x"]
    seen = []
    bulk.scan_pages_async(urls, Options(workers=4), reveal=[],
                          client_factory=lambda: client, checkpoint=lambda fs: seen.append(len(fs)))
    assert len(seen) == 2


def test_checkpoint_flushes_within_a_huge_host():
    client = FakeHttp(_route)
    urls = [f"http://a.com/{i}" for i in range(650)]   # un seul hôte, 650 pages
    calls = []
    bulk.scan_pages(urls, Options(workers=1), reveal=[],
                    client_factory=lambda: client, checkpoint=lambda fs: calls.append(len(fs)))
    assert len(calls) >= 3            # flush à 300, 600, + hôte terminé
    assert calls == sorted(calls)     # findings croissants


def test_checkpoint_flushes_within_huge_host_async():
    client = FakeHttp(_route)
    urls = [f"http://a.com/{i}" for i in range(650)]
    calls = []
    bulk.scan_pages_async(urls, Options(workers=2), reveal=[],
                          client_factory=lambda: client, checkpoint=lambda fs: calls.append(len(fs)))
    assert len(calls) >= 3
