"""BLOC 3 — largeur de formats + fournisseurs pilotés par données (mockés)."""
from clearkey import providers
from clearkey.detect import scan_blob
from clearkey.sources import Blob


def test_3a_smtp2go_format():
    f = scan_blob(Blob("x.env", "SMTP2GO_API_KEY=api-0123456789abcdef0123456789abcdef", True))
    assert any(x.confidence in ("high", "medium") for x in f)


def test_3b_providers_loaded_from_json_not_fallback():
    assert providers._DATA.exists()
    # équivalence avec les détections d'avant (quelques fournisseurs clés)
    assert providers.identify("smtp.sendgrid.net") == ("mail", "SendGrid")
    assert providers.identify("TWILIO_TOKEN") == ("sms", "Twilio")
    assert len(providers.FORMATS) >= 10


def test_3b_fallback_builtin_when_json_missing(monkeypatch, tmp_path):
    import clearkey.providers as p
    monkeypatch.setattr(p, "_DATA", tmp_path / "absent.json")
    mail, sms, fmts = p._load()
    assert mail["sendgrid"] == "SendGrid" and sms["twilio"] == "Twilio" and fmts
