"""Lancement de binaires externes en sous-processus — lecture seule du résultat.

`run_tool` ne lève JAMAIS : toute erreur (binaire absent, timeout, code non nul)
revient comme message dans le second membre du tuple. Jamais `shell=True` ;
arguments toujours en liste.
"""
from __future__ import annotations

import shutil
import subprocess


def resolve(name: str, override: str | None) -> str | None:
    """Chemin du binaire : `override` s'il est renseigné, sinon `shutil.which`,
    sinon None."""
    if override:
        return override
    return shutil.which(name)


def run_tool(argv: list[str], timeout: int) -> tuple[str, str | None]:
    """Lance `argv`, renvoie (stdout, erreur|None). Ne lève jamais.

    - succès (code 0) : (stdout, None) ;
    - code non nul : (stdout, <fin de stderr>) — le stdout déjà produit est gardé ;
    - binaire absent : ("", "binaire introuvable : …") ;
    - dépassement de délai : ("", "timeout après Ns : …")."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return "", f"binaire introuvable : {argv[0]!r}"
    except subprocess.TimeoutExpired:
        return "", f"timeout après {timeout}s : {argv[0]!r}"
    except OSError as e:  # garde-fou : jamais casser un scan
        return "", f"échec du lancement de {argv[0]!r} : {e}"
    out = proc.stdout or ""
    if proc.returncode != 0:
        tail = (proc.stderr or "")[-500:].strip()
        return out, f"code {proc.returncode} : {tail}" if tail else f"code {proc.returncode}"
    return out, None
