"""Précision : les faux positifs vus sur de vrais sites ne doivent plus sortir,
SANS casser la détection des vrais secrets.

Cas figés (tirés d'un rapport réel) :
- attribut HTML `data-token` (trouvé 658× via soft-404) ;
- champs de formulaire Citrix `*_password` dont la valeur = libellé "Password" ;
- `DATA_API_KEY` étiqueté à tort « fournisseur DATA ».
"""
from clearkey import credentials


def _rules(text, bare=False):
    return {r for (r, *_rest) in credentials.scan_text_lines(text, bare=bare)}


# --- faux positifs : ne doivent PLUS sortir ----------------------------------
def test_data_attribute_not_credential():
    assert "PLAINTEXT_CREDENTIAL" not in _rules('<div data-token="a1b2c3d4e5f6g7h8z9">')


def test_citrix_field_label_not_credential():
    js = ('{"singleauth_password":"Password",'
          '"domaindropdown_password":"Password",'
          '"checkbox_password":"Password"}')
    assert credentials.scan_text_lines(js) == []


def test_data_api_key_not_vendor_labeled():
    # « DATA » n'est pas un fournisseur → pas d'étiquette « API_KEY (DATA) ».
    hits = credentials.scan_text_lines('var x = {apikey:"DATA_API_KEY"}')
    assert all("(DATA)" not in t for (_r, t, *_rest) in hits)


# --- contrôles positifs : la vraie détection reste intacte -------------------
def test_lowercase_password_value_still_flagged():
    # Valeur minuscule derrière un nom de champ → toujours détectée.
    assert "PLAINTEXT_CREDENTIAL" in _rules('{"user_password":"hunter2logon"}')


def test_db_password_still_flagged():
    assert "DB_CREDENTIAL" in _rules("DB_PASSWORD=s3cr3tP@ssw0rd", bare=True)


def test_plain_token_still_flagged():
    # `token` (sans préfixe data-) avec une vraie valeur → toujours détecté.
    assert "PLAINTEXT_CREDENTIAL" in _rules('token="s3cr3tvalue1234"')
