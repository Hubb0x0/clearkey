"""Récupère des clés OBFUSQUÉES avant le scan littéral (bloc RECALL).

Trois dé-obfuscations rapides et bornées, sur le texte d'un blob :
- blobs base64 plausibles → décodés et re-scannés (une clé encodée redevient lisible) ;
- concaténations de chaînes JS (`"SG."+"abc"+"def"`) → réassemblées ;
- `String.fromCharCode(83,71,...)` → reconstruit en texte.

On renvoie des FRAGMENTS de texte supplémentaires ; le détecteur habituel s'en
charge ensuite (format reconnu après décodage ⇒ confiance « high »). Tout est
plafonné (taille, nombre de tentatives) pour rester rapide.
"""
from __future__ import annotations

import base64
import re

SCAN_CAP = 500_000      # on ne dé-obfusque que le début des très gros blobs
MAX_CANDIDATES = 400    # tentatives base64 max
MAX_DECODED = 200_000   # octets décodés cumulés max
MIN_B64 = 24            # longueur mini d'un blob base64 candidat
MAX_LITERALS = 20_000   # nombre de littéraux examinés pour les concaténations

_B64 = re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % MIN_B64)
# Littéral de chaîne, forme NON AMBIGUË : la classe exclut à la fois le guillemet
# et le backslash, donc `\\.` et « autre caractère » ne se chevauchent jamais →
# aucun backtracking possible (linéaire). L'ancienne forme (?:\\.|(?!\1).)* se
# chevauchait sur un backslash et explosait sur du JS minifié non fermé.
_STR = re.compile(r"""[\"](?:[^\"\\]|\\.)*[\"]|['](?:[^'\\]|\\.)*[']""")
_PLUS = re.compile(r"\s*\+\s*")   # séparateur de concaténation « "a" + "b" »
_FROMCHAR = re.compile(r"String\.fromCharCode\s*\(\s*([0-9xX,\s]+?)\)")


def _printable(b: bytes) -> bool:
    if len(b) < 8:
        return False
    ok = sum(1 for c in b if 9 <= c <= 13 or 32 <= c < 127)
    return ok / len(b) > 0.85


def expand(text: str) -> list[str]:
    """Fragments de texte dé-obfusqués à re-scanner (peut être vide)."""
    if not text:
        return []
    src = text[:SCAN_CAP]
    out: list[str] = []
    budget = MAX_DECODED

    # 1) base64 → décodage
    tries = 0
    for m in _B64.finditer(src):
        if tries >= MAX_CANDIDATES or budget <= 0:
            break
        tries += 1
        s = m.group(0)
        s = s[: len(s) - (len(s) % 4)]  # aligner sur un multiple de 4
        if len(s) < MIN_B64:
            continue
        try:
            dec = base64.b64decode(s, validate=True)
        except Exception:
            continue
        if _printable(dec):
            frag = dec.decode("latin-1")
            out.append(frag)
            budget -= len(frag)

    # 2) concaténations de chaînes réassemblées ("a" + "b" + "c" → "abc").
    # On repère les littéraux (bornés) et on fusionne ceux séparés UNIQUEMENT par
    # un « + ». Parcours LINÉAIRE des positions : aucun backtracking possible.
    lits = _STR.finditer(src)
    prev = None  # (fin, contenu-accumulé, nb-morceaux)
    examined = 0
    for mm in lits:
        examined += 1
        if examined > MAX_LITERALS:
            break
        content = mm.group(0)[1:-1]   # retire les guillemets délimiteurs
        if prev and _PLUS.fullmatch(src[prev[0]:mm.start()]):
            prev = (mm.end(), prev[1] + content, prev[2] + 1)
        else:
            if prev and prev[2] >= 2 and len(prev[1]) >= 8:
                out.append(prev[1])
            prev = (mm.end(), content, 1)
    if prev and prev[2] >= 2 and len(prev[1]) >= 8:
        out.append(prev[1])

    # 3) String.fromCharCode(...)
    for m in _FROMCHAR.finditer(src):
        nums = [n.strip() for n in m.group(1).split(",") if n.strip()]
        try:
            chars = "".join(chr(int(n, 0)) for n in nums)
        except (ValueError, OverflowError):
            continue
        if len(chars) >= 8 and _printable(chars.encode("latin-1", "replace")):
            out.append(chars)

    return out
