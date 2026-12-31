"""Étiquetage fournisseur resserré (cause racine n°4) : un nom de service ne doit
matcher qu'en MOT ENTIER, pas en sous-chaîne — sinon « temperature » (clé météo)
→ « Scaleway TEM », « template » → « Scaleway TEM », etc."""
from clearkey import providers


def test_temperature_is_not_scaleway():
    r = providers.identify("const temperature = sensor.temp; // weather widget")
    assert r is None or r[1] != "Scaleway TEM"


def test_template_is_not_scaleway():
    r = providers.identify("templateId = 42; item = list[0]; system = true")
    assert r is None or r[1] != "Scaleway TEM"


def test_scaleway_proper_still_matched():
    assert providers.identify("host: smtp.scaleway.com") == ("mail", "Scaleway TEM")


def test_camelcase_provider_name_still_matched():
    # Frontière arrière sensible à la casse : une MAJUSCULE après = nouveau mot
    # camelCase, le fournisseur reste reconnu.
    assert providers.identify("sendgridApiKey: 'x'") == ("mail", "SendGrid")


def test_short_name_not_substring_matched():
    # « ovh » (3 lettres) ne doit pas matcher « overhead ».
    r = providers.identify("overhead_cost = 100")
    assert r is None or r[1] != "OVH"
