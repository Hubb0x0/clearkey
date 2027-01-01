"""Soft-404 robuste à un jeton qui TOURNE (nonce WPCF7, CSRF, cache-buster).

Cas réel : un hôte renvoie 200 + la même page d'accueil pour TOUT chemin, mais la
page embarque un fallbackToken qui change à chaque requête. Sans normalisation du
jeton, deux rendus ont des signatures différentes → le soft-404 ne matche plus et
chaque chemin deviné est scanné (142 « secrets » = 1 page × 2 non-secrets)."""
from clearkey import calibrate

TPL = (b'<!DOCTYPE html><html><head><title>Accueil</title></head><body>'
       b'<script>var wpcf7={"fallbackToken":"%s","formId":4};</script>'
       b'<p>Bienvenue sur le site</p></body></html>')


def test_rotating_nonce_gives_same_signature():
    b1 = TPL % b"NHwxNzk4ODEzNDE2fDE3OTk0MTgyMTZ8ZTdiMTMzNzRiODEyMmFjZg"
    b2 = TPL % b"NHwxNzk4ODEzNDE3fDE3OTk0MTgyMTd8Yzk0NzkzMjhiYjJiYzgwNGM"
    assert calibrate._norm(b1) == calibrate._norm(b2)
    assert calibrate.Soft404(calibrate._norm(b1)).matches(b2)


def test_genuinely_different_page_not_matched():
    # Garde-fou : une VRAIE page distincte (vrai contenu) ne doit PAS être prise
    # pour la page passe-partout — sinon on n'écarterait pas que le bruit, on
    # raterait de vrais fichiers. (la normalisation ne doit pas tout aplatir)
    soft = calibrate.Soft404(calibrate._norm(TPL % b"AAAAAAAAAAAA1111BBBB"))
    real = (b'<!DOCTYPE html><html><body><h1>Configuration</h1>'
            b'<pre>SMTP_HOST=smtp.acme.test\nSMTP_PASSWORD=r3alSecretPw</pre>'
            b'</body></html>')
    assert not soft.matches(real)
