from clearkey.scan import Options, scan_url
from tests.conftest import FakeResp, FakeHttp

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
    assert any(SECRET in line for _s, line, _c in reveal)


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
