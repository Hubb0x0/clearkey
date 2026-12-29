"""Chantier #1 (regroupement par secret) + #2 (gravité contextuelle)."""
from clearkey.model import Finding, dedupe


def _f(rule, title, src, **kw):
    return Finding(rule, "HIGH", "medium", "secret", title, src, **kw)


def test_same_secret_on_many_pages_groups_to_one():
    fs = [_f("API_KEY_CREDENTIAL", "Clé d'API en clair (SendGrid) : SENDGRID_API_KEY",
             f"https://site/p{i}", provider="SendGrid") for i in range(9)]
    out = dedupe(fs)
    assert len(out) == 1
    g = out[0]
    assert g.occurrences == 9 and len(g.places) == 9
    assert sorted(g.places) == sorted(f"https://site/p{i}" for i in range(9))


def test_distinct_secrets_not_merged():
    fs = [_f("API_KEY_CREDENTIAL", "Clé d'API en clair (X) : K1", "u1", provider="X"),
          _f("API_KEY_CREDENTIAL", "Clé d'API en clair (X) : K2", "u2", provider="X")]
    assert len(dedupe(fs)) == 2


def test_public_provider_downgraded_to_low():
    out = dedupe([_f("API_KEY_CREDENTIAL", "… TinyMCE", "u", provider="TinyMCE")])
    assert out[0].severity == "LOW"


def test_live_secret_is_critical():
    out = dedupe([_f("SMTP_CREDENTIAL", "t", "u", provider="SendGrid", status="active")])
    assert out[0].severity == "CRITICAL"


def test_live_overrides_public():
    out = dedupe([_f("API_KEY_CREDENTIAL", "t", "u", provider="TinyMCE", status="active")])
    assert out[0].severity == "CRITICAL"


def test_group_keeps_best_confidence_and_leaks_no_value():
    SECRET = "SG." + "realvalue123456"
    fs = [_f("SMTP_CREDENTIAL", "Identifiant e-mail en clair (SendGrid) : SENDGRID_API_KEY",
             "u1", provider="SendGrid"),
          Finding("SMTP_CREDENTIAL", "HIGH", "high", "secret",
                  "Identifiant e-mail en clair (SendGrid) : SENDGRID_API_KEY", "u2",
                  provider="SendGrid")]
    out = dedupe(fs)
    assert len(out) == 1 and out[0].confidence == "high"
    assert out[0].occurrences == 2
    assert all(SECRET not in p for p in out[0].places)
    assert SECRET not in out[0].title
