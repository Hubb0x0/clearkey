"""Endpoints CVE connus (GET non-auth) qui fuitent des secrets — ex. Gravity SMTP."""
import json

from clearkey import detect
from clearkey.http import Resp
from clearkey.sources import Ctx, exposure


class Fake:
    def __init__(self, routes):
        self.routes = routes            # {chemin_exact: (body_bytes, ctype)}

    def fetch(self, url, follow=True):
        path = url.split("ex.test", 1)[-1] or "/"
        v = self.routes.get(path)
        if v is None:
            return Resp(404, {"Content-Type": "text/html"}, b"not found", url)
        body, ctype = v
        return Resp(200, {"Content-Type": ctype}, body, url)


def _ctx(cli):
    return Ctx(root="https://ex.test", base_url="https://ex.test/", home=None, client=cli)


def test_gravity_smtp_fuite_detectee_et_secret_extrait():
    report = json.dumps({
        "gravitysmtp_admin_config": {
            "system_report_clipboard": "...",
            "integrations": {"smtp": {"host": "smtp.ex.com",
                                      "password": "Gr4vitySmtpLeakPass!"},
                             "sendgrid": {"api_key": "SG.0aB1cD2eF3gH4iJ5kL6mN."
                                          "oP8qR9sT0uV1wX2yZ3aB4cD5eF6gH7iJ8kL9mN0oPq"}},
        }}).encode()
    cli = Fake({"/wp-json/gravitysmtp/v1/tests/mock-data?page=gravitysmtp-settings":
                (report, "application/json")})
    blobs, findings, errors = exposure.collect(_ctx(cli))
    assert any(f.rule == "GRAVITY_SMTP_LEAK" for f in findings), [f.rule for f in findings]
    found = []
    for b in blobs:
        found += detect.scan_blob(b, [])
    rules = [f.rule for f in found]
    assert any("SENDGRID" in r or "SECRET" in r or "CREDENTIAL" in r or "SMTP" in r
               for r in rules), rules


def test_reponse_generique_ignoree():
    # 200 mais sans les marqueurs → pas une fuite, rien ne doit sortir.
    cli = Fake({"/wp-json/gravitysmtp/v1/tests/mock-data?page=gravitysmtp-settings":
                (b'{"code":"rest_no_route"}', "application/json")})
    blobs, findings, errors = exposure.collect(_ctx(cli))
    assert not any(f.rule == "GRAVITY_SMTP_LEAK" for f in findings)
