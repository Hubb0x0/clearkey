@echo off
rem Lanceur clearkey pour Windows (double-clic ou ligne de commande).
rem   double-clic           -> demande les URL (ou lit urls.txt)
rem   scan.bat https://a     -> scanne cette URL
rem Les rapports (html + json + sarif) vont dans resultats\<horodatage>\,
rem puis le rapport HTML et le dossier s'ouvrent automatiquement.
setlocal enabledelayedexpansion
cd /d "%~dp0"

rem --- Python ----------------------------------------------------------------
where python >nul 2>&1 && (set "PY=python") || (set "PY=py")

rem --- Cibles : arguments, sinon on DEMANDE le fichier .txt des URL ----------
set "TARGETS=%*"
if "%TARGETS%"=="" (
  set "FILE=urls.txt"
  set /p "FILE=Chemin du fichier .txt contenant les URL (une par ligne) [urls.txt] : "
  rem retirer d'eventuels guillemets ^(glisser-deposer du fichier^)
  set "FILE=!FILE:"=!"
  if not exist "!FILE!" ( echo Fichier introuvable : !FILE! & pause & exit /b 1 )
  set "TARGETS=!FILE!"
)

rem --- Confirmation de propriete (--check-live envoie TES cles aux fournisseurs)
set /p "OWN=Confirmes-tu auditer TES propres actifs ? (oui/non) "
if /i "%OWN%"=="oui" goto ok
if /i "%OWN%"=="o"   goto ok
if /i "%OWN%"=="yes" goto ok
if /i "%OWN%"=="y"   goto ok
echo Annule. & pause & exit /b 1
:ok

rem --- Rappel (non bloquant) : outils externes facultatifs -------------------
where nuclei >nul 2>&1 || echo Note : 'nuclei' introuvable dans le PATH - installez-le pour l'activer ^(facultatif^).
where wpscan >nul 2>&1 || echo Note : 'wpscan' introuvable dans le PATH - installez-le pour l'activer ^(facultatif^).
where trufflehog >nul 2>&1 || echo Note : 'trufflehog' introuvable dans le PATH - installez-le pour l'activer ^(facultatif^).

rem --- Preferer le FLUX FILTRE clearkey s'il existe a cote du fichier choisi --
rem Le generateur d'URL ecrit deux fichiers : urls.txt (TOUT le brut) et
rem clearkey-feed.txt (liste reduite/diverse/« risque d'abord »). On prend
rem toujours le flux filtre quand il est la : bien plus rapide et meilleur signal.
if exist "%TARGETS%" (
  for %%F in ("%TARGETS%") do ( set "TDIR=%%~dpF" & set "TNAME=%%~nxF" )
  if /i not "!TNAME!"=="clearkey-feed.txt" (
    if exist "!TDIR!clearkey-feed.txt" (
      echo Flux filtre detecte -^> clearkey-feed.txt ^(au lieu de !TNAME!^).
      set "TARGETS=!TDIR!clearkey-feed.txt"
    )
  )
)

rem --- Horodatage fiable via Python ------------------------------------------
for /f %%i in ('%PY% -c "import datetime;print(datetime.datetime.now().strftime('%%Y%%m%%d-%%H%%M%%S'))"') do set "STAMP=%%i"
set "OUT=resultats\%STAMP%"

rem --- Fichier de pages -> TOUJOURS mode page par page + async --------------
rem Une liste d'URL est deja ciblee (1 page = 1 cible) : on fait 1 GET par URL,
rem SANS crawl ni Wayback ni buckets. Explorer chaque URL comme un site entier
rem (mode par defaut) ferait des milliers de requetes lentes vers archive.org,
rem meme pour quelques centaines d'URL. Les arguments URL directs, eux, gardent
rem le mode exhaustif (exploration d'un site).
set "MODE="
if exist "%TARGETS%" (
  for /f %%n in ('%PY% -c "import sys;print(sum(1 for l in open(sys.argv[1],encoding='utf-8',errors='replace') if l.strip() and not l.lstrip().startswith('#')))" "%TARGETS%"') do set "N=%%n"
  set "MODE=--pages --async"
  echo Liste de !N! URL -^> mode page par page ^(async, 1 requete par URL, sans Wayback^).
)

set "SUB="
set /p "WANTSUB=Explorer aussi les sous-domaines via crt.sh ? (oui/non) [non] "
if /i "!WANTSUB!"=="oui" set "SUB=--expand-subdomains"
if /i "!WANTSUB!"=="o"   set "SUB=--expand-subdomains"
set "PYTHONPATH=."
%PY% -m clearkey %TARGETS% %MODE% --thorough %SUB% --check-live --i-own-these-assets --out-dir "%OUT%"
set "RC=%ERRORLEVEL%"

if exist "%OUT%\rapport.html" (
  start "" "%OUT%\rapport.html"
  start "" "%OUT%"
)
echo.
pause
exit /b %RC%
