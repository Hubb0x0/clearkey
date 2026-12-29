"""Coffre chiffré pour les secrets révélés — 100 % stdlib, aucune dépendance.

clearkey ne met JAMAIS de valeur de secret en clair sur le disque. Mais le
propriétaire d'un site peut vouloir relire PLUS TARD ses propres secrets trouvés.
On écrit alors un fichier CHIFFRÉ, protégé par un mot de passe qu'il choisit :

- dérivation de clé : scrypt (hashlib), lent exprès → coûteux à forcer ;
- chiffrement       : keystream HMAC-SHA256 en mode compteur (CTR), XOR au texte ;
- intégrité         : encrypt-then-MAC (HMAC-SHA256) → toute altération détectée.

Pas d'AES en bibliothèque standard : HMAC-SHA256 employé comme PRF en mode CTR est
une construction de chiffrement de flux saine, et l'authentification sépare clé de
chiffrement et clé MAC (dérivées distinctement). Le mot de passe n'est jamais
stocké ; perdu, le coffre est irrécupérable (c'est le but).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct

_MAGIC = b"CLEARKEY-VAULT-v1"
# scrypt : N=2^14, r=8, p=1 → ~16 Mio de mémoire, sous la limite stdlib par défaut.
_N, _R, _P = 2 ** 14, 8, 1
_SALT, _NONCE, _TAG = 16, 16, 32
_WRAP = 76


class VaultError(Exception):
    """Mot de passe faux, fichier altéré, ou format invalide."""


def _derive(password: str, salt: bytes) -> tuple[bytes, bytes]:
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                        n=_N, r=_R, p=_P, dklen=64, maxmem=0)
    return dk[:32], dk[32:]          # (clé de chiffrement, clé MAC) — séparées


def _keystream(enc_key: bytes, nonce: bytes, n: int) -> bytes:
    out, counter = bytearray(), 0
    while len(out) < n:
        out += hmac.new(enc_key, nonce + struct.pack(">Q", counter),
                        hashlib.sha256).digest()
        counter += 1
    return bytes(out[:n])


def _xor(data: bytes, ks: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, ks))


def seal(plaintext: bytes, password: str) -> bytes:
    """Chiffre `plaintext` sous `password`. Renvoie le CONTENU du fichier coffre."""
    if not password:
        raise VaultError("mot de passe vide")
    salt, nonce = os.urandom(_SALT), os.urandom(_NONCE)
    enc_key, mac_key = _derive(password, salt)
    ct = _xor(plaintext, _keystream(enc_key, nonce, len(plaintext)))
    body = salt + nonce + ct
    tag = hmac.new(mac_key, _MAGIC + body, hashlib.sha256).digest()
    blob = base64.b64encode(_MAGIC + body + tag).decode("ascii")
    lines = ["clearkey vault v1 — fichier chiffré (ne pas éditer à la main)",
             "# ouvrez-le avec :  clearkey --ouvrir-coffre <ce fichier>"]
    lines += [blob[i:i + _WRAP] for i in range(0, len(blob), _WRAP)]
    return ("\n".join(lines) + "\n").encode("utf-8")


def open_vault(filebytes: bytes, password: str) -> bytes:
    """Déchiffre un contenu de coffre. Lève VaultError si le mot de passe est
    faux, si le fichier a été altéré, ou si ce n'est pas un coffre clearkey."""
    b64 = "".join(ln for ln in filebytes.decode("utf-8", "replace").splitlines()
                  if ln and not ln.startswith(("clearkey vault", "#")))
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception:
        raise VaultError("fichier illisible (ce n'est pas un coffre clearkey)")
    if len(raw) < len(_MAGIC) + _SALT + _NONCE + _TAG or raw[:len(_MAGIC)] != _MAGIC:
        raise VaultError("ce n'est pas un coffre clearkey (ou il est tronqué)")
    body, tag = raw[len(_MAGIC):-_TAG], raw[-_TAG:]
    salt = body[:_SALT]
    nonce = body[_SALT:_SALT + _NONCE]
    ct = body[_SALT + _NONCE:]
    enc_key, mac_key = _derive(password, salt)
    if not hmac.compare_digest(hmac.new(mac_key, _MAGIC + body, hashlib.sha256).digest(), tag):
        raise VaultError("mot de passe incorrect, ou fichier altéré")
    return _xor(ct, _keystream(enc_key, nonce, len(ct)))
