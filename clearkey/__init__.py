"""clearkey — chasse exhaustive aux identifiants SMTP / clés d'API exposés en clair.

À partir d'une liste d'URL (VOS actifs), couvre le maximum d'endroits où une clé
peut traîner : HTML, bundles JS + source maps, config inline, variables de build
publiques, service workers, commentaires, fichiers de config devinables (+ leurs
sauvegardes), endpoints de config (actuator, phpinfo…), en-têtes, listings de
répertoire, archives, dépôts .git exposés, versions archivées (Wayback) et
buckets cloud listables. Lecture seule, non destructeur.
"""
__version__ = "0.1.0"
