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


def test_snippet_ligne_courte_inchangee():
    s = 'window.SHOPIFY_STOREFRONT_TOKEN = "6b8389f098fc612456d1dac1e6a70a11";'
    assert cli._snippet(s) == s


def test_snippet_jeton_noye_dans_page_minifiee():
    tok = "6b8389f098fc612456d1dac1e6a70a11"
    # jeton perdu au milieu de 160 000 caractères de HTML minifié
    giant = "<x>" * 20000 + f'window.SHOPIFY_STOREFRONT_TOKEN="{tok}";' + "</y>" * 20000
    out = cli._snippet(giant)
    assert tok in out                       # le jeton reste visible EN ENTIER
    assert len(out) <= 2000                 # mais la ligne géante est coupée
    assert out.startswith("…") and out.endswith("…")


def test_snippet_coupe_meme_sans_mot_cle():
    val = "AKIA1234567890ABCDEF"
    giant = "a" * 5000 + val + "b" * 5000   # pas de mot-clé : on garde le plus long run
    out = cli._snippet(giant)
    assert val in out and len(out) <= 2010   # plafond ~2000 + les « … »


def test_reveal_tronque_dans_laffichage(capsys):
    # Littéral fragmenté exprès : ne doit pas ressembler à une vraie clé dans le source.
    tok = "sk_" + "live_" + "0123456789abcdefghijABCD"
    giant = "<div>" * 10000 + f"STRIPE_SECRET={tok}" + "</div>" * 10000
    cli._print_cleartext([("http://a/app.js", giant, [], "HIGH", "Stripe", "clé")])
    out = capsys.readouterr().err
    assert tok in out and "…" in out and len(out) < 6000
