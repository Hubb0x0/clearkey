"""clearkey : chasse exhaustive aux identifiants SMTP / clés d'API exposés.

Usage : clearkey urls.txt           (un URL par ligne)
        clearkey https://a https://b
Exhaustif par défaut ; --fast pour alléger.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import threading

# Noms d'étapes en clair pour l'affichage en direct.
_SRC_FR = {"pages": "pages", "files": "fichiers devinés", "endpoints": "endpoints",
           "exposure": "exposition", "archive": "archive web", "buckets": "buckets cloud"}


def _make_progress():
    """Afficheur d'avancement en direct (thread-safe), sur stderr. Ne montre
    jamais de valeur de secret : seulement l'hôte, l'étape et un décompte."""
    lock = threading.Lock()

    def progress(ev):
        kind, host = ev.get("kind"), ev.get("host", "")
        with lock:
            if kind == "start":
                print(f">> {host} — analyse en cours...", file=sys.stderr, flush=True)
            elif kind == "source" and ev.get("found"):
                etape = _SRC_FR.get(ev["name"], ev["name"])
                print(f"   - {host} / {etape} : {ev['found']} indice(s)", file=sys.stderr, flush=True)
            elif kind == "done":
                n = ev.get("found", 0)
                msg = f"[OK] {host} — {n} indice(s) en clair" if n else f" .   {host} — aucune valeur en clair"
                print(msg, file=sys.stderr, flush=True)
            # --- mode liste de pages (bulk) ---
            elif kind == "host_start":
                print(f">> {host} — {ev.get('pages', 0)} page(s)...", file=sys.stderr, flush=True)
            elif kind == "page":
                print(f"   {host} : {ev.get('done')}/{ev.get('total')} pages — "
                      f"{ev.get('found', 0)} indice(s)", file=sys.stderr, flush=True)
            elif kind == "host_done":
                n = ev.get("found", 0)
                msg = (f"[OK] {host} — {ev.get('pages', 0)} page(s), {n} indice(s)" if n
                       else f" .   {host} — {ev.get('pages', 0)} page(s), aucune valeur")
                print(msg, file=sys.stderr, flush=True)
            elif kind == "host_extra":
                print(f"   {host} : recherche approfondie "
                      f"(assets JS, source maps, chemins sensibles, dumps d'env)...",
                      file=sys.stderr, flush=True)
            elif kind == "throttle":
                print(f" ~  {host} coupe la connexion (anti-flood) — "
                      f"pause puis ralentissement de cet hôte...", file=sys.stderr, flush=True)
            elif kind == "validate":
                print(f"[*] vérification des clés encore actives ({ev.get('count', 0)})...",
                      file=sys.stderr, flush=True)
    return progress

from . import __version__, report
from .model import ClearkeyError, crank, dedupe
from .scan import Options, scan

FORMATS = ["table", "json", "html", "sarif", "junit"]
CONFIDENCES = ["high", "medium", "low"]
_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _read_targets(args) -> list[str]:
    urls: list[str] = []
    for item in args.targets:
        if os.path.isfile(item):
            with open(item, encoding="utf-8", errors="replace") as fh:
                urls += [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
        else:
            urls.append(item)
    urls += args.url
    seen, out = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def _confirm_ownership(args) -> None:
    if args.i_own_these_assets:
        return
    if sys.stdin.isatty():
        ans = input("Confirmez-vous posséder ces actifs, ou être autorisé à les auditer ? "
                    "(oui/non) ").strip().lower()
        if ans not in ("oui", "o", "yes", "y"):
            raise ClearkeyError("annulé")
    else:
        raise ClearkeyError("confirmation requise : relancez avec --i-own-these-assets "
                            "(à n'utiliser que pour VOS actifs)")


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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="clearkey", description=__doc__.splitlines()[0])
    p.add_argument("targets", nargs="*", help="URL(s), ou un fichier .txt (un URL par ligne)")
    p.add_argument("--url", action="append", default=[], help="une URL (répétable)")
    p.add_argument("-f", "--format", choices=FORMATS, default="table")
    p.add_argument("-o", "--output", help="écrire le rapport dans un fichier")
    p.add_argument("--out-dir", metavar="DOSSIER",
                   help="écrire rapport.html + rapport.json + rapport.sarif dans ce dossier, "
                        "AU FIL DE L'EAU (réécrits après chaque hôte terminé — des résultats "
                        "même si le scan est coupé) et afficher un résumé à l'écran")
    p.add_argument("--fast", action="store_true",
                   help="alléger : pas de crawl profond, ni mutations, ni archive, ni buckets")
    p.add_argument("--max-pages", type=int, default=25, help="pages max crawlées par site (--deep)")
    p.add_argument("--max-snapshots", type=int, default=25, help="captures Wayback max par URL")
    p.add_argument("--no-wayback", action="store_true", help="ne pas interroger archive.org")
    p.add_argument("--no-buckets", action="store_true", help="ne pas chercher de buckets cloud")
    p.add_argument("--bucket-aggressive", action="store_true",
                   help="élargir la recherche de buckets aux noms génériques (findings moins fiables)")
    p.add_argument("--bucket-max-requests", type=int, default=60,
                   help="plafond de requêtes de listing de buckets par URL")
    p.add_argument("--bucket-max-objects", type=int, default=15,
                   help="plafond d'objets de bucket récupérés par URL")
    p.add_argument("--no-mutations", action="store_true", help="ne pas décliner les sauvegardes de config")
    p.add_argument("--check-live", action="store_true",
                   help="tester si les clés trouvées sont encore actives (envoie la clé au "
                        "fournisseur, VOS clés uniquement)")
    p.add_argument("--show-secrets", action="store_true",
                   help="afficher les valeurs en clair à l'écran (refusé avec -o ou un format non-table)")
    p.add_argument("--vault", "--coffre", dest="vault", metavar="FICHIER",
                   help="écrire les secrets en clair dans un COFFRE CHIFFRÉ "
                        "(mot de passe que vous choisissez) — relisible via --ouvrir-coffre")
    p.add_argument("--ouvrir-coffre", "--open-vault", dest="open_vault", metavar="FICHIER",
                   help="déchiffrer un coffre et afficher son contenu à l'écran "
                        "(demande le mot de passe) ; n'effectue aucun scan")
    p.add_argument("--vault-pass", dest="vault_pass", metavar="MDP",
                   help="mot de passe du coffre (sinon demandé au clavier, ou $CLEARKEY_VAULT_PASS)")
    p.add_argument("--min-confidence", choices=CONFIDENCES, default="low",
                   help="n'afficher que les résultats d'au moins cette confiance")
    p.add_argument("--fail-on", choices=_SEV_ORDER + ["none"], default="none",
                   help="code de sortie 1 si un résultat atteint cette sévérité (pour la CI)")
    p.add_argument("--baseline", metavar="RAPPORT.json",
                   help="comparer à un rapport JSON antérieur : marquer les findings "
                        "nouveaux et lister ceux corrigés depuis (suivi des corrections)")
    p.add_argument("--timeout", type=int, default=15, help="secondes par requête")
    p.add_argument("--delay", type=float, default=0.0, help="pause entre requêtes (par hôte)")
    p.add_argument("--workers", type=int, default=None,
                   help="hôtes analysés en parallèle (défaut : AUTO — autant que d'hôtes "
                        "distincts en --pages/--by-host, pour aller vite ; plafonné à 100)")
    p.add_argument("--by-host", action="store_true",
                   help="réduire la liste aux hôtes distincts et scanner chaque SITE une fois "
                        "(exhaustif) — idéal pour une grosse liste d'URL d'un même site")
    p.add_argument("--pages", action="store_true",
                   help="mode liste de pages : récupérer EXACTEMENT chaque URL une fois "
                        "(sans re-crawl), groupé par hôte et poli — pour de très grandes listes")
    p.add_argument("--async", dest="use_async", action="store_true",
                   help="avec --pages : ordonnancer les fetches via asyncio (plafond = --workers)")
    p.add_argument("--follow-assets", action="store_true",
                   help="avec --pages : suivre les bundles JS même-domaine + source maps "
                        "+ service workers/manifests (1×/hôte) — plus de clés trouvées")
    p.add_argument("--probe-host", action="store_true",
                   help="avec --pages : sonder les chemins sensibles et endpoints de dump "
                        "d'env (/actuator/env, phpinfo, _profiler, .env, .git, backups…) 1×/hôte")
    p.add_argument("--thorough", action="store_true",
                   help="avec --pages : raccourci pour --follow-assets + --probe-host "
                        "(couverture maximale ; un peu plus lent)")
    p.add_argument("--expand-subdomains", action="store_true",
                   help="découvrir les sous-domaines via Certificate Transparency (crt.sh) "
                        "et les ajouter aux cibles — VOS domaines uniquement")
    # --- Intégrations externes : Nuclei & WPScan (auto si installés) ---
    p.add_argument("--no-nuclei", action="store_true", help="ne pas lancer Nuclei")
    p.add_argument("--no-wpscan", action="store_true", help="ne pas lancer WPScan")
    p.add_argument("--nuclei-bin", metavar="CHEMIN", help="binaire nuclei (sinon PATH)")
    p.add_argument("--wpscan-bin", metavar="CHEMIN", help="binaire wpscan (sinon PATH)")
    p.add_argument("--nuclei-args", default="", metavar="\"…\"",
                   help="arguments natifs supplémentaires passés à nuclei (pass-through)")
    p.add_argument("--wpscan-args", default="", metavar="\"…\"",
                   help="arguments natifs supplémentaires passés à wpscan (pass-through)")
    p.add_argument("--nuclei-timeout", type=int, default=300,
                   help="temps mur max du processus nuclei (s)")
    p.add_argument("--wpscan-timeout", type=int, default=600,
                   help="temps mur max du processus wpscan (s)")
    p.add_argument("--integration-workers", type=int, default=4,
                   help="processus Nuclei/WPScan simultanés max (défaut 4)")
    p.add_argument("--wpscan-api-token", default="", metavar="JETON",
                   help="jeton WPVulnDB (sinon $WPSCAN_API_TOKEN)")
    p.add_argument("--no-trufflehog", action="store_true", help="ne pas lancer TruffleHog")
    p.add_argument("--trufflehog-bin", metavar="CHEMIN", help="binaire trufflehog (sinon PATH)")
    p.add_argument("--trufflehog-args", default="", metavar="\"…\"",
                   help="arguments natifs supplémentaires passés à trufflehog (pass-through)")
    p.add_argument("--trufflehog-timeout", type=int, default=600,
                   help="temps mur max du processus trufflehog (s)")
    p.add_argument("--trufflehog-only-verified", action="store_true",
                   help="ne garder que les secrets VÉRIFIÉS vivants (anti-faux-positifs)")
    p.add_argument("--no-cleartext-file", action="store_true",
                   help="ne pas écrire secrets-en-clair.txt dans --out-dir")
    p.add_argument("--i-own-these-assets", action="store_true",
                   help="confirme sans question que ces actifs vous appartiennent")
    p.add_argument("--quiet", action="store_true",
                   help="masquer l'avancement en direct (ne garder que le rapport)")
    p.add_argument("-V", "--version", action="version", version=f"clearkey {__version__}")
    return p


# Plafond de parallélisme en mode AUTO : assez pour couvrir une centaine d'hôtes
# en parallèle (1 hôte par worker) sans faire exploser le nombre de threads.
AUTO_WORKERS_CAP = 100


def _auto_workers(args, targets: list) -> int:
    """Nombre d'hôtes traités en parallèle. Si --workers n'est pas donné, on le
    cale sur le nombre d'hôtes DISTINCTS (le scan va alors aussi vite que la
    politesse par hôte le permet), plafonné. Chaque hôte reste séquentiel."""
    if args.workers is not None:
        return max(1, args.workers)
    if args.pages:
        from .http import host_of
        n = len({host_of(u) for u in targets})
    elif args.by_host:
        n = len(targets)          # déjà réduit aux racines d'hôtes
    else:
        return 8                  # scan profond classique : quelques URL
    return max(4, min(n, AUTO_WORKERS_CAP))


def _gate(findings, fail_on: str) -> int:
    if fail_on == "none":
        return 0
    from .model import rank, SEVERITIES
    threshold = rank(fail_on.upper())
    return 1 if any(rank(f.severity) <= threshold for f in findings) else 0


def main(argv=None) -> int:
    # Filet de sécurité d'encodage : sur une console hérité (cp1252/cp850 sous
    # Windows), un caractère non représentable ferait planter print(). On remplace
    # au lieu de planter (sans forcer l'UTF-8, pour garder les accents natifs).
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(errors="replace")
        except Exception:
            pass
    args = build_parser().parse_args(argv)
    # Mode « ouvrir un coffre » : aucun scan, on déchiffre et on affiche.
    if getattr(args, "open_vault", None):
        return _open_vault_cmd(args)
    try:
        targets = _read_targets(args)
        if not targets:
            raise ClearkeyError("aucune cible : donnez une URL, ou un fichier .txt qui en liste une par ligne")
        if args.show_secrets and (args.output or args.format != "table"):
            raise ClearkeyError("--show-secrets est réservé à l'affichage écran : "
                                "retirez -o et gardez le format table")
        if args.use_async and not args.pages:
            raise ClearkeyError("--async n'a de sens qu'avec --pages (mode liste de pages)")
        if args.by_host:
            from .bulk import hosts as _hosts
            targets = _hosts(targets)
        _confirm_ownership(args)

        # Découverte passive de sous-domaines (crt.sh) → élargit les cibles.
        if args.expand_subdomains:
            from . import discover
            from .http import Http, host_of, normalize
            dcli = Http(timeout=args.timeout)
            try:
                extra = discover.expand(targets, dcli, host_of, normalize)
            finally:
                try:
                    dcli.close()
                except Exception:
                    pass
            if extra:
                print(f"crt.sh : +{len(extra)} sous-domaine(s) ajouté(s) aux cibles",
                      file=sys.stderr)
                targets = targets + extra
            else:
                print("crt.sh : aucun sous-domaine ajouté "
                      "(service injoignable ou rien trouvé)", file=sys.stderr)

        workers = _auto_workers(args, targets)
        bucket_kw = dict(bucket_aggressive=args.bucket_aggressive,
                         bucket_max_requests=args.bucket_max_requests,
                         bucket_max_objects=args.bucket_max_objects)
        if args.fast:
            opts = Options.fast(max_pages=min(args.max_pages, 5), timeout=args.timeout,
                                delay=args.delay, workers=workers,
                                check_live=args.check_live, **bucket_kw)
        else:
            opts = Options(deep=True, max_pages=args.max_pages,
                           max_snapshots=0 if args.no_wayback else args.max_snapshots,
                           mutations=not args.no_mutations,
                           do_wayback=not args.no_wayback, do_buckets=not args.no_buckets,
                           timeout=args.timeout, delay=args.delay, workers=workers,
                           check_live=args.check_live, **bucket_kw)

        # Couverture accrue en mode --pages (sans effet ailleurs : le scan profond
        # fait déjà tout ça). --thorough = les deux.
        if args.thorough:
            args.follow_assets = args.probe_host = True
        opts.follow_assets = args.follow_assets
        opts.probe_host = args.probe_host

        # Intégrations externes (Nuclei/WPScan) : mapper les flags puis résoudre
        # les binaires UNE fois (auto-activées si présentes).
        opts.nuclei = not args.no_nuclei
        opts.wpscan = not args.no_wpscan
        opts.nuclei_bin = args.nuclei_bin
        opts.wpscan_bin = args.wpscan_bin
        opts.nuclei_args = args.nuclei_args
        opts.wpscan_args = args.wpscan_args
        opts.nuclei_timeout = args.nuclei_timeout
        opts.wpscan_timeout = args.wpscan_timeout
        opts.integration_workers = args.integration_workers
        opts.wpscan_api_token = args.wpscan_api_token
        opts.trufflehog = not args.no_trufflehog
        opts.trufflehog_bin = args.trufflehog_bin
        opts.trufflehog_args = args.trufflehog_args
        opts.trufflehog_timeout = args.trufflehog_timeout
        opts.trufflehog_only_verified = args.trufflehog_only_verified
        from .integrations import resolve_binaries
        resolve_binaries(opts, emit=lambda m: print(m, file=sys.stderr))

        if args.pages:
            mode = "liste de pages (async)" if args.use_async else "liste de pages"
        else:
            mode = "par hôte" if args.by_host else ("mode rapide" if args.fast else "exhaustif")
        print(f"clearkey : audit de {len(targets)} actif(s) — {mode} — "
              f"{workers} hôte(s) en parallèle", file=sys.stderr)
        # reveal collecté si on valide en direct, affiche les secrets, écrit un
        # coffre, OU écrit secrets-en-clair.txt dans --out-dir.
        _want_cleartext = bool(args.out_dir and not args.no_cleartext_file)
        reveal = [] if (args.check_live or args.show_secrets or args.vault
                        or _want_cleartext) else None
        progress = None if args.quiet else _make_progress()

        # Rapport AU FIL DE L'EAU : avec --out-dir, on réécrit les fichiers après
        # chaque hôte terminé — on a déjà des résultats même si le scan est coupé.
        keep = crank(args.min_confidence)
        checkpoint = None
        if args.out_dir:
            os.makedirs(args.out_dir, exist_ok=True)
            _ck_lock = threading.Lock()

            def checkpoint(raw):
                snap = [f for f in dedupe(raw) if crank(f.confidence) <= keep]
                with _ck_lock:
                    _write_reports(args.out_dir, snap,
                                   ["(rapport partiel — scan en cours…)"])

        if args.pages:
            from . import bulk
            engine = bulk.scan_pages_async if args.use_async else bulk.scan_pages
            findings, errors, reveal = engine(targets, opts, reveal=reveal,
                                              progress=progress, checkpoint=checkpoint)
        else:
            findings, errors, reveal = scan(targets, opts, reveal=reveal,
                                            progress=progress, checkpoint=checkpoint)
        if not args.quiet:
            print("", file=sys.stderr)  # ligne vide avant le rapport

        # --baseline : comparer à un rapport antérieur (marque new/same + corrigés)
        fixed = []
        if args.baseline:
            from . import baseline
            fixed = baseline.annotate(findings, args.baseline)

        # filtre de confiance pour l'affichage (keep déjà calculé plus haut)
        shown = [f for f in findings if crank(f.confidence) <= keep]

        if args.out_dir:
            written = _write_reports(args.out_dir, shown, errors)   # écriture finale
            print(report.render("table", shown, errors))   # résumé à l'écran
            print(f"\nRapports écrits dans : {args.out_dir}", file=sys.stderr)
            for pth in written:
                print(f"  - {pth}", file=sys.stderr)
            if _want_cleartext:
                ct = _write_cleartext_file(args.out_dir, reveal or [])
                if ct:
                    print(f"  - {ct}  (/!\\ SECRETS EN CLAIR — ne pas partager)",
                          file=sys.stderr)
        else:
            out = report.render(args.format, shown, errors)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as fh:
                    fh.write(out)
                print(f"Rapport écrit : {args.output}", file=sys.stderr)
            else:
                print(out)
        if args.show_secrets:
            _print_cleartext(reveal or [])
        if args.vault:
            _write_vault(args, reveal or [])
        if args.baseline:
            _print_diff(findings, fixed)
        return _gate(findings, args.fail_on)
    except ClearkeyError as e:
        print(f"erreur : {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrompu", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
