"""Calibration soft-404 par hôte.

Beaucoup de sites renvoient 200 + une page générique (accueil, SPA, page
d'erreur « jolie ») pour TOUT chemin, même inexistant. Scanner ces pages comme
si elles existaient produit des faux positifs en série — le même contenu répété
sur chaque URL devinée — et gaspille du temps.

On sonde un chemin aléatoire qui ne doit pas exister : s'il répond 200 avec un
corps, l'hôte est un « catch-all », et on retient une signature de cette page
générique. Une page dont la signature correspond est ensuite écartée (c'est la
page passe-partout, pas un vrai contenu distinct). Lecture seule, aucune valeur
ne sort d'ici.
"""
from __future__ import annotations

import re

from .http import FetchError

# Deux chemins qui ne doivent exister sur aucun site légitime.
_PROBES = ("/clearkey_nope_7xq2k9z4w1b", "/clearkey-missing-a1b2c3d4e5.html")
# On neutralise chiffres, longs hexs et le jeton de sonde pour que deux pages du
# même gabarit (seul le chemin varie) donnent la même signature.
_NORM = re.compile(rb"[0-9a-f]{8,}|\d+|clearkey[-_][a-z0-9]+", re.I)
# Jeton/nonce/hash qui TOURNE à chaque requête (CSRF, nonce WPCF7, cache-buster,
# JWT…) : long (>=16) et alphanumérique MIXTE (au moins une lettre ET un chiffre).
# Sans ça, un nonce base64 comme « NHwxNzk4… » survit et deux rendus de la MÊME
# page passe-partout ont des signatures différentes → le soft-404 ne matche plus
# et chaque page devinée est scannée (faux positifs en série). On l'enlève AVANT
# le reste. Un mot pur ou un segment de chemin (sans chiffre) n'est pas touché.
_TOKEN = re.compile(rb"(?=[a-z0-9]*[a-z])(?=[a-z0-9]*[0-9])[a-z0-9]{16,}")
_CAP = 200_000


def _norm(body: bytes) -> bytes:
    n = body[:_CAP].lower()
    n = _TOKEN.sub(b"", n)                 # jetons/nonces/hash mixtes qui tournent
    n = _NORM.sub(b"", n)                  # hex, chiffres, jeton de sonde
    return b" ".join(n.split())


class Soft404:
    """Signature d'une page passe-partout renvoyée pour n'importe quel chemin."""
    __slots__ = ("norm",)

    def __init__(self, norm: bytes):
        self.norm = norm

    def matches(self, body: bytes) -> bool:
        """La page `body` est-elle la même page passe-partout ? Conservateur :
        on n'écarte qu'un contenu identique (SPA/accueil) ou visiblement issu du
        même gabarit (même préfixe + longueur voisine). Dans le doute, on scanne."""
        if not body:
            return False
        n = _norm(body)
        if not n or not self.norm:
            return False
        if n == self.norm:                      # contenu identique (cas le plus courant)
            return True
        a, b = self.norm, n                     # même gabarit, contenu très voisin
        return a[:256] == b[:256] and abs(len(a) - len(b)) <= max(64, len(a) // 20)


def calibrate(client, root: str):
    """Renvoie un Soft404 si l'hôte répond 200 à un chemin bidon, sinon None
    (l'hôte fait de vrais 404 → on fait confiance aux codes). Ne lève jamais."""
    for probe in _PROBES:
        try:
            r = client.fetch(root + probe, follow=True)
        except FetchError:
            return None                         # un hôte qui échoue sur le bidon n'est pas catch-all
        except Exception:
            return None
        if r.status == 200 and r.body:
            return Soft404(_norm(r.body))
    return None
