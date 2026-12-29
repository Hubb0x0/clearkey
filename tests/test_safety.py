"""Non-régression : la dé-obfuscation ne doit JAMAIS geler sur une entrée piège
(chaîne non fermée + backslashes qui faisait exploser l'ancien regex _CONCAT)."""
import time

from clearkey import deobfuscate
from clearkey.detect import scan_blob
from clearkey.sources import Blob


def test_deobfuscate_no_catastrophic_backtracking():
    evils = [
        '"' + "\\" * 120,
        "var k=" + '"' + "\\" * 200 + " suite sans guillemet fermant",
        "'" + "\\" * 300,
        ('"a"+' * 500) + '"b',          # longue chaîne de concat + fin qui échoue
    ]
    start = time.time()
    for e in evils:
        deobfuscate.expand(e * 20)      # amplifié
        scan_blob(Blob("piege.js", e, False))
    assert time.time() - start < 5.0    # linéaire : largement sous la seconde


def test_concatenation_still_reassembled():
    # la correction garde la fonctionnalité : "SG." + "xxxx" → recomposé
    frags = deobfuscate.expand('const k = "SG." + "abcdefgh" + "ijklmnop";')
    assert any("SG.abcdefghijklmnop" in f for f in frags)
