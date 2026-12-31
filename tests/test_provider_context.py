"""Étiquetage fournisseur par DOMAINE : un nom de marque qui flotte en prose ne
doit pas étiqueter un identifiant voisin ; un vrai hôte (smtp.xxx) le doit."""
from clearkey import detect
from clearkey.sources import Blob

VALUE = "Zx9Qw3Er7Tn2Lp5Vq8Wm1"       # valeur plausible (ni exemple ni placeholder)


def _providers(text):
    return {f.provider for f in detect.scan_blob(Blob("cfg.env", text, True))}


def test_brand_name_in_prose_does_not_label():
    # « Mailgun » cité en commentaire, sans hôte : l'identifiant voisin ne doit
    # PAS être étiqueté Mailgun (il reste générique).
    text = f'# integration powered by Mailgun\napi_key = "{VALUE}"'
    assert "Mailgun" not in _providers(text)


def test_real_host_does_label():
    # Hôte réel (smtp.mailgun.org) à côté : l'étiquette Mailgun est légitime.
    text = f'EMAIL_HOST = smtp.mailgun.org\nMAIL_PASSWORD = "{VALUE}"'
    assert "Mailgun" in _providers(text)
