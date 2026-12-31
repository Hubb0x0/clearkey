"""Carte de recon — phases 2 & 3 : formulaires (dont login), paramètres, rendu texte."""
from clearkey.model import Finding
from clearkey.reconmap import ReconMap
from tests.conftest import FakeResp

LOGIN_HTML = (b"<html><body><form action='/login' method='POST'>"
              b"<input name='username' type='text'>"
              b"<input name='pwd' type='password'>"
              b"<button>ok</button></form></body></html>")


def test_login_form_detected_with_fields():
    rm = ReconMap()
    rm.observe(FakeResp(status=200, body=LOGIN_HTML, ctype="text/html", url="https://x.test/page"))
    forms = rm.to_dict()["forms"]
    assert len(forms) == 1
    f = forms[0]
    assert f["login"] is True
    assert f["method"] == "post"
    assert f["action"] == "https://x.test/login"          # action résolue en absolu
    assert {c["name"] for c in f["fields"]} == {"username", "pwd"}


def test_form_fields_feed_parameters():
    rm = ReconMap()
    rm.observe(FakeResp(body=LOGIN_HTML, ctype="text/html", url="https://x.test/page"))
    assert set(rm.to_dict()["parameters"]["x.test"]) >= {"username", "pwd"}


def test_query_string_params_recorded():
    rm = ReconMap()
    rm.observe(FakeResp(body=b"ok", ctype="text/plain", url="https://x.test/s?q=hello&page=2"))
    assert set(rm.to_dict()["parameters"]["x.test"]) == {"q", "page"}


def test_identical_form_deduplicated():
    rm = ReconMap()
    rm.observe(FakeResp(body=LOGIN_HTML, ctype="text/html", url="https://x.test/a"))
    rm.observe(FakeResp(body=LOGIN_HTML, ctype="text/html", url="https://x.test/b"))
    assert len(rm.to_dict()["forms"]) == 1                 # même formulaire sur 2 pages → 1


def test_non_html_body_has_no_forms():
    rm = ReconMap()
    rm.observe(FakeResp(body=b'{"ok": true}', ctype="application/json", url="https://x.test/api"))
    assert rm.to_dict()["forms"] == []


def test_to_text_has_sections():
    rm = ReconMap()
    rm.observe(FakeResp(status=200, body=LOGIN_HTML, ctype="text/html", url="https://x.test/page"))
    rm.finalize([Finding("SMTP_CREDENTIAL", "HIGH", "medium", "secret",
                         "Identifiant e-mail", "https://x.test/.env", "SMTP")])
    txt = rm.to_text()
    assert "CARTE DE RECONNAISSANCE" in txt
    assert "FORMULAIRES" in txt and "[LOGIN]" in txt
    assert "FINDINGS" in txt and "SMTP_CREDENTIAL" in txt
