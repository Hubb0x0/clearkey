"""Rendu et écriture des résultats pour la CLI : affichage trié des secrets en
clair, rapports (html/json/sarif) au fil de l'eau, coffre chiffré, dump
`secrets-en-clair.txt`, et résumé de comparaison à une référence.

Séparé de `cli.py` (qui garde le parsing d'arguments et l'orchestration `main`) :
une responsabilité par fichier. Aucune valeur de secret ne sort hors de
`secrets-en-clair.txt` (opt-out) et du coffre chiffré.
"""
from __future__ import annotations

import os
import re
import sys

from . import report
from .model import ClearkeyError

_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_SEV_TAG = {"CRITICAL": "CRITIQUE", "HIGH": "ÉLEVÉ", "MEDIUM": "MOYEN",
            "LOW": "PUBLIC", "INFO": "INFO"}


_SNIPPET_KW = ("storefront", "client_secret", "access_key", "secret_key",
               "api_key", "apikey", "secret", "token", "password", "passwd",
               "credential", "auth", "api", "key", "pass", "dsn")


def _snippet(text: str, width: int = 220, hardcap: int = 2000) -> str:
    """Tronque une ligne énorme (page minifiée) AUTOUR du jeton, sans le couper.
    On garde le jeton (plus long run proche d'un mot-clé de secret) en entier et un
    peu de contexte ; le reste du bruit HTML est remplacé par « … »."""
    t = text.strip()
    if len(t) <= width:
        return t
    runs = list(re.finditer(r"[A-Za-z0-9_\-./=+:~]{12,}", t))
    low = t.lower()
    kwpos = min((low.find(k) for k in _SNIPPET_KW if k in low), default=-1)
    anchor = None
    if kwpos != -1:
        after = [r for r in runs if r.start() >= kwpos]   # la VALEUR suit le nom
        anchor = after[0] if after else None
    if anchor is None and runs:
        anchor = max(runs, key=lambda r: r.end() - r.start())
    if anchor is None:
        return t[:width].rstrip() + " …(tronqué)"
    s0, e0 = anchor.start(), anchor.end()
    if kwpos != -1 and kwpos < s0:
        s0 = kwpos                                        # inclut le nom (TOKEN=…)
    w = min(hardcap, max(width, (e0 - s0) + 40))
    center = (s0 + e0) // 2
    s = max(0, center - w // 2)
    e = min(len(t), s + w)
    s = max(0, e - w)
    return ("…" if s > 0 else "") + t[s:e] + ("…" if e < len(t) else "")


def _cleartext_report(reveal: list) -> str:
    """Construit l'affichage TRIÉ des secrets en clair (vrais secrets d'abord,
    jetons publics à part). Même rendu pour l'écran (--show-secrets) et le
    coffre chiffré (--vault). Renvoie le texte complet."""
    lines = ["SECRETS EN CLAIR (à ne partager avec personne)"]
    if not reveal:
        lines.append("  aucun")
        return "\n".join(lines)
    # Regroupe par (emplacement, ligne) ; garde la gravité la plus forte vue pour
    # cette ligne et fusionne les contextes. (tuple rétro-compatible : [0]=source,
    # [1]=ligne, [2]=ctx, puis [3]=gravité, [4]=fournisseur, [5]=titre.)
    agg: dict = {}
    for entry in reveal:
        where, line = entry[0], entry[1]
        ctx = entry[2] if len(entry) > 2 else []
        sev = entry[3] if len(entry) > 3 else "HIGH"
        prov = entry[4] if len(entry) > 4 else ""
        rank = _SEV_RANK.get(sev, 1)
        cur = agg.get((where, line))
        if cur is None or rank < cur["rank"]:
            agg[(where, line)] = {"rank": rank, "sev": sev, "prov": prov, "ctx": list(ctx)}
        else:
            for c in ctx:
                if c not in cur["ctx"]:
                    cur["ctx"].append(c)
    rows = sorted(((w, l, v) for (w, l), v in agg.items()),
                  key=lambda it: (it[2]["rank"], it[0]))
    reels = [r for r in rows if r[2]["rank"] <= 2]     # CRITIQUE / ÉLEVÉ / MOYEN
    publics = [r for r in rows if r[2]["rank"] >= 3]    # jetons publics (LOW/INFO)

    def _bloc(titre: str, items: list) -> None:
        lines.append("")
        lines.append(f"  — {titre} —")
        if not items:
            lines.append("    (aucun)")
            return
        for where, line, v in items:
            tag = _SEV_TAG.get(v["sev"], v["sev"])
            label = f"[{tag}] {v['prov']}".rstrip()
            lines.append(f"  {label}  {where}")
            lines.append(f"      {_snippet(line)}")
            for c in v["ctx"]:
                lines.append(f"        · {_snippet(c)}")

    _bloc(f"/!\\ VRAIS SECRETS A TRAITER ({len(reels)})", reels)
    _bloc(f"jetons publics - sans gravite ({len(publics)})", publics)
    return "\n".join(lines)


def _print_cleartext(reveal: list) -> None:
    print("\n" + _cleartext_report(reveal), file=sys.stderr)


def _get_vault_password(args, confirm: bool) -> str:
    """Mot de passe du coffre : --vault-pass, sinon $CLEARKEY_VAULT_PASS, sinon
    demandé au clavier (sans écho). À la CRÉATION, on le demande deux fois."""
    import getpass
    pw = getattr(args, "vault_pass", None) or os.environ.get("CLEARKEY_VAULT_PASS")
    if not pw:
        pw = getpass.getpass("Mot de passe du coffre : ")
        if confirm and pw != getpass.getpass("Confirmez le mot de passe : "):
            raise ClearkeyError("les mots de passe ne correspondent pas")
    if not pw:
        raise ClearkeyError("mot de passe vide : coffre non écrit")
    return pw


def _write_vault(args, reveal: list) -> None:
    """Écrit les secrets révélés dans un COFFRE CHIFFRÉ (opt-in --vault)."""
    from . import vault
    pw = _get_vault_password(args, confirm=True)
    blob = vault.seal(_cleartext_report(reveal).encode("utf-8"), pw)
    tmp = args.vault + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(blob)
    os.replace(tmp, args.vault)
    print(f"\nCoffre chiffré écrit : {args.vault}", file=sys.stderr)
    print("  Rouvrez-le avec :  clearkey --ouvrir-coffre "
          f"{args.vault}", file=sys.stderr)
    print("  GARDEZ votre mot de passe : sans lui, le coffre est IRRÉCUPÉRABLE.",
          file=sys.stderr)


def _open_vault_cmd(args) -> int:
    """Mode --ouvrir-coffre : déchiffre un coffre et l'affiche à l'écran."""
    from . import vault
    try:
        with open(args.open_vault, "rb") as fh:
            data = fh.read()
    except OSError as e:
        print(f"erreur : coffre introuvable : {e}", file=sys.stderr)
        return 2
    try:
        pw = _get_vault_password(args, confirm=False)
        clear = vault.open_vault(data, pw)
    except (ClearkeyError, vault.VaultError) as e:
        print(f"erreur : {e}", file=sys.stderr)
        return 2
    print("\n" + clear.decode("utf-8", "replace"), file=sys.stderr)
    return 0


def _write_reports(out_dir: str, findings: list, errors: list) -> list:
    """Écrit rapport.html/.json/.sarif dans out_dir, de façon ATOMIQUE (écriture
    dans un .tmp puis renommage) : un lecteur ne voit jamais un fichier à moitié
    écrit, même pendant un flush au fil de l'eau. Renvoie les chemins écrits."""
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for fmt, name in (("html", "rapport.html"), ("json", "rapport.json"),
                      ("sarif", "rapport.sarif")):
        path = os.path.join(out_dir, name)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(report.render(fmt, findings, errors))
        os.replace(tmp, path)   # atomique sur le même volume
        written.append(path)
    return written


_CLEARTEXT_HEADER = (
    "========================================================================\n"
    "  SECRETS EN CLAIR  —  clearkey\n"
    "  AVERTISSEMENT : ce fichier contient des secrets DÉCHIFFRÉS, lisibles\n"
    "  par quiconque y accède. Ne le versionnez pas, ne le partagez pas.\n"
    "  Supprimez-le après traitement, ou préférez le coffre chiffré (--vault).\n"
    "========================================================================\n\n"
)


def _write_cleartext_file(out_dir: str, reveal: list) -> str | None:
    """Écrit `secrets-en-clair.txt` dans out_dir : en-tête d'avertissement +
    rapport trié `_cleartext_report`. N'écrit RIEN et renvoie None si `reveal`
    est vide. Écriture atomique (.tmp → os.replace), permissions 0600 best-effort.
    Renvoie le chemin écrit."""
    if not reveal:
        return None
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "secrets-en-clair.txt")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(_CLEARTEXT_HEADER + _cleartext_report(reveal) + "\n")
    # chmod AVANT le rename : os.replace conserve le mode de la source, donc le
    # fichier final n'est jamais exposé en 0644, même brièvement (POSIX).
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def _print_diff(findings: list, fixed: list) -> None:
    """Résumé de comparaison à la référence (nouveau / inchangé / corrigé)."""
    new = sum(1 for f in findings if f.change == "new")
    print(f"\nComparaison à la référence : {new} nouveau(x), "
          f"{len(findings) - new} inchangé(s), {len(fixed)} corrigé(s)", file=sys.stderr)
    for rule, prov, title in fixed[:20]:
        print(f"  corrigé : {title}", file=sys.stderr)
    if len(fixed) > 20:
        print(f"  … (+{len(fixed) - 20})", file=sys.stderr)
