"""Nonces CSRF publics et clés « *_public » dans une URL ne sont pas des secrets.

Tirés du cas réel (cultuurparticipatie.nl) : le fallbackToken WPCF7 (nonce qui
tourne) était classé PLAINTEXT_CREDENTIAL, et l'URL de recherche ES dont
l'utilisateur finit par « _public » était classée « mot de passe en clair » HIGH."""
from clearkey import detect
from clearkey.sources import Blob


def _f(text, bare=False):
    return detect.scan_blob(Blob("x", text, bare))


def test_wpcf7_fallback_token_not_secret():
    text = 'var wpcf7={"fallbackToken":"NHwxNzk4ODEzNDE2fDE3OTk0.abcDEF123456","formId":4};'
    assert all(f.category != "secret" for f in _f(text))


def test_wpnonce_not_secret():
    assert all(f.category != "secret" for f in _f('var c={"_wpnonce":"a1b2c3d4e5f6a7b8"};'))


def test_csrf_token_not_secret():
    assert all(f.category != "secret" for f in _f('{"csrf_token":"9f8e7d6c5b4a3f2e1d0c"}'))


def test_public_user_url_is_not_plaintext_credential():
    # utilisateur « *_public » -> clé publique (faible), jamais un mot de passe HIGH.
    text = 'search:"https://acme_public:nbP9xQvKmTr4WsLz8Hdc@es.example.test:443"'
    fs = _f(text)
    rules = {f.rule for f in fs}
    assert "PLAINTEXT_CREDENTIAL" not in rules
    assert all(f.severity in ("LOW", "INFO") for f in fs)


def test_private_user_url_still_flagged():
    # Garde-fou inverse : un utilisateur NON public garde le finding mot de passe.
    text = 'db:"https://admin:nbP9xQvKmTr4WsLz8Hdc@db.example.test:5432"'
    rules = {f.rule for f in _f(text)}
    assert "PLAINTEXT_CREDENTIAL" in rules or "DB_CREDENTIAL" in rules
