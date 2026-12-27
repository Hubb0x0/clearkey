#!/usr/bin/env bash
# Lanceur clearkey (Git-Bash / Linux / macOS).
#   ./scan.sh                         -> demande les URL (ou lit urls.txt)
#   ./scan.sh https://a https://b     -> scanne ces URL
# Les rapports (html + json + sarif) sont écrits dans resultats/<horodatage>/,
# puis le rapport HTML et le dossier sont ouverts automatiquement.
set -uo pipefail
cd "$(dirname "$0")"                       # se placer dans le dossier du projet

PY="python"; command -v python >/dev/null 2>&1 || PY="python3"

# --- Cibles : arguments, sinon urls.txt, sinon on demande --------------------
TARGETS=("$@")
if [ ${#TARGETS[@]} -eq 0 ]; then
  if [ -f urls.txt ]; then
    echo "Lecture de urls.txt"
    TARGETS=(urls.txt)
  else
    read -rp "URL(s) à scanner (séparées par un espace) : " line
    # shellcheck disable=SC2206
    TARGETS=($line)
  fi
fi
[ ${#TARGETS[@]} -eq 0 ] && { echo "Aucune URL."; exit 1; }

# --- Confirmation de propriété (--check-live envoie TES clés aux fournisseurs) -
read -rp "Confirmes-tu auditer TES propres actifs ? (oui/non) " own
case "${own,,}" in oui|o|yes|y) ;; *) echo "Annulé."; exit 1 ;; esac

STAMP="$("$PY" -c "import datetime;print(datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))")"
OUT="resultats/$STAMP"

PYTHONPATH=. "$PY" -m clearkey "${TARGETS[@]}" \
  --check-live --i-own-these-assets --out-dir "$OUT"
rc=$?

# --- Ouvrir le rapport HTML + le dossier -------------------------------------
open_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cmd.exe //c start "" "$(cygpath -w "$1")" >/dev/null 2>&1 && return
  fi
  for o in xdg-open open; do
    command -v "$o" >/dev/null 2>&1 && "$o" "$1" >/dev/null 2>&1 && return
  done
}
if [ -f "$OUT/rapport.html" ]; then
  open_path "$OUT/rapport.html"
  open_path "$OUT"
fi
exit $rc
