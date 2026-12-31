"""Collecteurs : chacun rassemble du texte (blobs) à analyser et/ou émet des
findings structurels (fichier exposé, bucket listable, listing de répertoire).

Un collecteur est une fonction `collect(ctx) -> (blobs, findings, errors)` :
- blobs   : list[Blob] (source, texte, bare) à passer aux détecteurs ;
- findings: list[Finding] déjà formés (exposition, pas un secret en soi) ;
- errors  : list[str] (hôte injoignable, etc.).

`bare=True` autorise les valeurs sans guillemets (fichiers .env/config) et
active la détection par entropie ; `bare=False` pour le HTML/JS livré.
"""
from __future__ import annotations

from collections import namedtuple
from dataclasses import dataclass, field

from ..http import Http, Resp

Blob = namedtuple("Blob", "source text bare")


@dataclass
class Ctx:
    root: str                      # https://host (sans chemin)
    base_url: str                  # l'URL d'origine fournie
    home: Resp | None              # réponse de la page d'accueil (si récupérée)
    client: Http
    deep: bool = False
    max_pages: int = 25
    max_snapshots: int = 25
    mutations: bool = True
    do_wayback: bool = True
    do_buckets: bool = True
    bucket_aggressive: bool = False      # élargir la liste de candidats buckets
    bucket_max_requests: int = 60        # plafond de requêtes de listing par URL
    bucket_max_objects: int = 15         # plafond d'objets récupérés par URL
    aggressive_discovery: bool = False   # max zone grise : surface de découverte GET étendue (lecture seule)
    wordlist_paths: tuple = ()           # chemins supplémentaires d'une wordlist externe (--wordlist)
    soft404: object = None               # signature de la page passe-partout de l'hôte (voir calibrate)
    field_errors: list = field(default_factory=list)
