"""Intégration TruffleHog : scanne le CONTENU récupéré (pas une URL).

TruffleHog lit des fichiers, pas un site. clearkey écrit donc les blobs récupérés
dans un dossier temporaire (ContentSink), puis lance `trufflehog filesystem` dessus.
~800 détecteurs, vérification des secrets vivants, décodage base64/hex intégré.

La valeur du secret (`Raw`/`Redacted`) n'est JAMAIS recopiée dans un Finding.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import threading

from ..model import Finding
from . import runner


class ContentSink:
    """Dossier temporaire sécurisé où clearkey dépose le contenu récupéré pour
    TruffleHog. Déduplique par hash du contenu, borne le nombre de fichiers et la
    taille totale, et garde un manifeste nom_de_fichier → URL d'origine.

    Thread-safe (le scan écrit depuis plusieurs threads d'hôtes)."""

    MAX_FILES = 5000
    MAX_BYTES = 200 * 1024 * 1024

    def __init__(self, max_files: int | None = None, max_bytes: int | None = None):
        self.dir = tempfile.mkdtemp(prefix="clearkey-th-")
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        self.max_files = max_files or self.MAX_FILES
        self.max_bytes = max_bytes or self.MAX_BYTES
        self._manifest: dict[str, str] = {}   # nom de fichier → première URL source
        self._seen: set[str] = set()           # hashes de contenu déjà écrits
        self._files = 0
        self._bytes = 0
        self._lock = threading.Lock()

    def add(self, source: str, text: str) -> None:
        """Écrit `text` une fois (dédup par hash), dans les limites. Ne lève jamais."""
        if not text:
            return
        data = text.encode("utf-8", "replace")
        h = hashlib.sha1(data).hexdigest()
        with self._lock:
            if h in self._seen:
                return
            if self._files >= self.max_files or self._bytes + len(data) > self.max_bytes:
                return
            self._seen.add(h)
            name = h + ".txt"
            self._manifest[name] = source
            self._files += 1
            self._bytes += len(data)
        try:
            with open(os.path.join(self.dir, name), "wb") as fh:
                fh.write(data)
        except OSError:
            pass

    def origin_of(self, filepath: str) -> str | None:
        """URL d'origine d'un fichier du sink (TruffleHog donne un chemin absolu)."""
        return self._manifest.get(os.path.basename(filepath))

    def cleanup(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


def _location(o: dict, sink, root: str) -> str:
    meta = o.get("SourceMetadata")
    if isinstance(meta, dict):
        data = meta.get("Data")
        if isinstance(data, dict):
            fsd = data.get("Filesystem")
            if isinstance(fsd, dict):
                f = fsd.get("file")
                if isinstance(f, str) and f:   # un "file" non-str ne doit pas lever
                    return (sink.origin_of(f) if sink else None) or f
    return root


def parse(stdout: str, sink=None, root: str = "") -> list[Finding]:
    """Une ligne JSONL TruffleHog = un secret. Lignes vides/illisibles ignorées.
    `Verified:true` → CRITICAL (status actif), sinon HIGH. Jamais la valeur `Raw`."""
    out = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(o, dict):
            continue
        det = str(o.get("DetectorName") or o.get("DetectorType") or "?")
        verified = bool(o.get("Verified"))
        loc = _location(o, sink, root)
        sev = "CRITICAL" if verified else "HIGH"
        status = "active" if verified else "unknown"
        title = f"{det} (vérifié)" if verified else det
        out.append(Finding(f"TRUFFLEHOG:{det}", sev, "high", "secret", title, loc,
                           provider=det, status=status))
    return out


def run(sink, opts) -> tuple[list[Finding], list[str]]:
    """Lance `trufflehog filesystem <sink.dir>` et renvoie (findings, errors).
    Suppose `opts.trufflehog_bin` résolu (non None). Ne lève jamais."""
    argv = [opts.trufflehog_bin, "filesystem", sink.dir, "--json"]
    if getattr(opts, "trufflehog_only_verified", False):
        argv.append("--only-verified")
    argv += runner.split_args(getattr(opts, "trufflehog_args", "") or "")
    stdout, err = runner.run_tool(argv, opts.trufflehog_timeout)
    findings = parse(stdout, sink)
    errors = [f"trufflehog : {err}"] if err else []
    return findings, errors
