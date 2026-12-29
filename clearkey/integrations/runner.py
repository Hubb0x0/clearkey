"""Lancement de binaires externes en sous-processus — lecture seule du résultat.

`run_tool` ne lève JAMAIS : toute erreur (binaire absent, timeout, code non nul)
revient comme message dans le second membre du tuple. Jamais `shell=True` ;
arguments toujours en liste.
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess


def split_args(s: str, windows: bool | None = None) -> list[str]:
    """Découpe une chaîne d'arguments natifs en liste (pass-through).

    Sur Windows, `shlex` POSIX mange les antislashs des chemins
    (``C:\\templates`` → ``C:templates``) : on y découpe en mode non-POSIX puis
    on retire les guillemets entourant chaque token, pour garder les chemins
    intacts tout en gérant les arguments entre guillemets."""
    if not s:
        return []
    if windows is None:
        windows = os.name == "nt"
    if not windows:
        return shlex.split(s)
    out = []
    for tok in shlex.split(s, posix=False):
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "\"'":
            tok = tok[1:-1]
        out.append(tok)
    return out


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
