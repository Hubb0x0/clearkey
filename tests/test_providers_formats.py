"""Catalogue élargi de formats de clés d'API (détection « high », motifs ancrés).
Chaque clé factice respecte le format réel ; on vérifie règle + fournisseur, et
qu'une clé PUBLIQUE (Stripe pk_live_) n'est pas prise pour un secret."""
from clearkey import credentials, providers


def _hits(text):
    return {(r, prov) for (r, _t, _c, prov, *_x) in credentials.scan_text_lines(text)}


def test_json_catalog_loaded_not_fallback():
    # La source de vérité (providers.json) est bien chargée et enrichie.
    assert len(providers.FORMATS) >= 25
    names = {n for _rx, _k, n in providers.FORMATS}
    assert {"Google API", "Slack", "Stripe", "Anthropic", "OpenAI"} <= names


def test_new_api_formats_detected():
    cases = {
        'k="AIza' + "0" * 35 + '"': "Google API",
        'k="xoxb-' + "0" * 24 + '"': "Slack",
        'k="sk_live_' + "0" * 24 + '"': "Stripe",
        'k="sk-ant-' + "A" * 30 + '"': "Anthropic",
        'k="sk-proj-' + "A" * 24 + '"': "OpenAI",
        'k="glpat-' + "A" * 20 + '"': "GitLab",
        'k="npm_' + "a" * 36 + '"': "npm",
        'k="hf_' + "a" * 34 + '"': "Hugging Face",
        'k="dop_v1_' + "a" * 64 + '"': "DigitalOcean",
        'k="123456789:' + "A" * 35 + '"': "Telegram (bot)",
    }
    for text, prov in cases.items():
        assert ("API_KEY_CREDENTIAL", prov) in _hits(text), f"non détecté : {prov}"


def test_stripe_public_key_not_flagged():
    # pk_live_ est une clé PUBLIABLE (front) → ne doit PAS être signalée en secret.
    assert not any(r == "API_KEY_CREDENTIAL" for r, _p in _hits("pk_live_" + "0" * 30))


def test_short_sk_not_openai():
    # « sk-court » ne doit pas être pris pour une clé OpenAI (format ancré).
    assert not any(p == "OpenAI" for _r, p in _hits('x="sk-abc123"'))
