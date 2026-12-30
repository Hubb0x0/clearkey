from clearkey.scan import Options, scan, scan_url
from tests.conftest import FakeResp, FakeHttp
from types import SimpleNamespace


def _factory(route):
    # scan.py construit le client via Http.from_opts(opts) : on expose un
    # faux client avec la meme fabrique (ignore opts).
    return SimpleNamespace(from_opts=lambda opts: FakeHttp(route))

SECRET = "SG.AbCdEfGh12345678.ZzYyXxWw0011223344556677889900aabbCCddEE"


def _route(url, method):
    if url == "https://ex.test/" or url == "https://ex.test":
        return FakeResp(body=b'<html><script>window.__ENV__={SENDGRID_API_KEY:"'
                             + SECRET.encode() + b'"}</script></html>',
                        url="https://ex.test/")
    if url.endswith("/.env"):
        return FakeResp(body=b"MAIL_PASSWORD=Zx7Qk2Vb9\nMAIL_HOST=smtp.sendgrid.net",
                        ctype="text/plain")
    return None


def test_scan_url_end_to_end_no_value_leak():
    client = FakeHttp(_route)
    opts = Options.fast()  # pas de wayback/buckets/mutations : rapide et déterministe
    reveal = []
    findings, errors = scan_url("https://ex.test/", client, opts, reveal)
    rules = {f.rule for f in findings}
    assert "EXPOSED_FILE" in rules                      # /.env exposé
    assert any(r in ("SMTP_CREDENTIAL",) for r in rules)  # identifiant détecté
    # la valeur du secret n'apparaît dans AUCUN titre/source de finding
    assert all(SECRET not in f.title and SECRET not in f.source for f in findings)
    # mais elle est disponible dans le canal reveal (écran uniquement)
    assert any(SECRET in entry[1] for entry in reveal)


def test_fast_mode_skips_heavy_sources():
    calls = []

    def route(url, method):
        calls.append(url)
        if url.rstrip("/") == "https://ex.test":
            return FakeResp(body=b"<html></html>", url="https://ex.test/")
        return None

    scan_url("https://ex.test/", FakeHttp(route), Options.fast(), None)
    assert not any("web.archive.org" in u for u in calls)      # pas de wayback
    assert not any("s3.amazonaws.com" in u for u in calls)     # pas de buckets
    assert not any(u.endswith("/config.php.swp") for u in calls)  # pas de mutations


def _multi_route(url, method):
    # deux hôtes, chacun avec un /.env exposant un identifiant
    for host in ("a.test", "b.test"):
        if url.rstrip("/") == f"https://{host}":
            return FakeResp(body=b"<html></html>", url=f"https://{host}/")
        if url == f"https://{host}/.env":
            return FakeResp(body=b"MAIL_PASSWORD=secretAB12\nMAIL_HOST=smtp.sendgrid.net",
                            ctype="text/plain")
    return None


def test_workers_parallel_gives_correct_deduped_results(monkeypatch):
    # client NEUF par hôte via la factory (pas d'objet partagé entre threads)
    monkeypatch.setattr("clearkey.scan.Http", _factory(_multi_route))
    opts = Options.fast(workers=4)  # 2 URL, 4 workers > 1
    findings, errors, _ = scan(["https://a.test/", "https://b.test/"], opts)
    # EXPOSED_FILE sur a.test et b.test : regroupé en un finding, 2 emplacements
    locs = set()
    for f in findings:
        if f.rule == "EXPOSED_FILE":
            locs |= set(f.places)
    assert any("a.test" in s for s in locs) and any("b.test" in s for s in locs)
    # chaque (rule, provider, title) est unique après regroupement
    keys = [(f.rule, f.provider, f.title) for f in findings]
    assert len(keys) == len(set(keys))


def test_same_url_twice_is_deduped(monkeypatch):
    monkeypatch.setattr("clearkey.scan.Http", _factory(_multi_route))
    once, _, _ = scan(["https://a.test/"], Options.fast(workers=1))
    twice, _, _ = scan(["https://a.test/", "https://a.test/"], Options.fast(workers=2))
    assert len(twice) == len(once)  # le même actif deux fois ne double pas les findings


def test_progress_callback_live_events_no_value_leak():
    """L'avancement en direct émet start/source/done et ne fuit aucune valeur."""
    client = FakeHttp(_route)
    events = []
    scan_url("https://ex.test/", client, Options.fast(), [], progress=events.append)
    kinds = [e["kind"] for e in events]
    assert kinds[0] == "start" and kinds[-1] == "done"
    assert any(e["kind"] == "source" for e in events)
    assert all(e.get("host") == "ex.test" for e in events)
    # aucun événement ne contient la valeur du secret
    import json
    assert all(SECRET not in json.dumps(e) for e in events)
    # le décompte final est un entier positif (des indices ont été trouvés)
    done = [e for e in events if e["kind"] == "done"][0]
    assert isinstance(done["found"], int) and done["found"] >= 1
