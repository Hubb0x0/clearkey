"""Affichage --show-secrets trié : vrais secrets d'abord, jetons publics à part."""
from clearkey import cli


def test_reveal_secrets_avant_publics(capsys):
    reveal = [
        ("http://a/app.js", "SHOPIFY_STOREFRONT_TOKEN=abc", ["front"],
         "LOW", "Shopify (Storefront)", "jeton public"),
        ("http://a/.env", "SMTP_PASS=secret123", ["mail.ex.com"],
         "HIGH", "SMTP", "identifiant SMTP"),
    ]
    cli._print_cleartext(reveal)
    out = capsys.readouterr().err
    i_sec, i_pub = out.index("VRAIS SECRETS"), out.index("jetons publics")
    assert i_sec < i_pub                                   # bloc secrets en premier
    assert out.index("SMTP_PASS=secret123") < i_pub        # le vrai secret est au-dessus
    assert out.index("SHOPIFY_STOREFRONT_TOKEN") > i_pub   # le public est en bas
    assert "[ÉLEVÉ] SMTP" in out and "[PUBLIC] Shopify (Storefront)" in out


def test_reveal_meme_ligne_garde_la_plus_forte_gravite(capsys):
    # Une même ligne vue en LOW puis HIGH : elle doit finir dans les vrais secrets.
    reveal = [
        ("http://a/x", "TOKEN=xyz", [], "LOW", "", "t"),
        ("http://a/x", "TOKEN=xyz", [], "HIGH", "Stripe", "clé"),
    ]
    cli._print_cleartext(reveal)
    out = capsys.readouterr().err
    assert out.index("TOKEN=xyz") < out.index("jetons publics")
    assert out.count("TOKEN=xyz") == 1                     # pas de doublon


def test_reveal_vide(capsys):
    cli._print_cleartext([])
    assert "aucun" in capsys.readouterr().err


def test_reveal_retrocompat_3uplets(capsys):
    cli._print_cleartext([("http://a/x", "KEY=1", [])])    # ancien format sans gravité
    out = capsys.readouterr().err
    assert "KEY=1" in out and "VRAIS SECRETS" in out
