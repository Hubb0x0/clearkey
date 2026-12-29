@echo off
rem Lanceur "reveler" clearkey (Windows) : AFFICHE LES SECRETS EN CLAIR A L'ECRAN.
rem   - RIEN n'est ecrit sur disque (aucun --out-dir) ;
rem   - les valeurs s'affichent UNIQUEMENT dans CETTE fenetre ;
rem   - ne partage pas cet affichage (capture, copier-coller, etc.).
rem A utiliser APRES scan.bat : scan.bat produit le rapport (sans valeurs,
rem partageable) ; reveler.bat montre les cles en clair, rien que pour toi.
setlocal enabledelayedexpansion
cd /d "%~dp0"

rem --- Python ----------------------------------------------------------------
where python >nul 2>&1 && (set "PY=python") || (set "PY=py")

rem --- Cibles : arguments, sinon on DEMANDE le fichier .txt des URL ----------
set "TARGETS=%*"
if "%TARGETS%"=="" (
  set "FILE=urls.txt"
  set /p "FILE=Chemin du fichier .txt contenant les URL (une par ligne) [urls.txt] : "
  set "FILE=!FILE:"=!"
  if not exist "!FILE!" ( echo Fichier introuvable : !FILE! & pause & exit /b 1 )
  set "TARGETS=!FILE!"
)

rem --- Confirmation de propriete (on sonde TES actifs et on revele tes cles) --
set /p "OWN=Confirmes-tu auditer TES propres actifs ? (oui/non) "
if /i "%OWN%"=="oui" goto ok
if /i "%OWN%"=="o"   goto ok
if /i "%OWN%"=="yes" goto ok
if /i "%OWN%"=="y"   goto ok
echo Annule. & pause & exit /b 1
:ok

rem --- Preferer le FLUX FILTRE clearkey-feed.txt s'il existe a cote ----------
if exist "%TARGETS%" (
  for %%F in ("%TARGETS%") do ( set "TDIR=%%~dpF" & set "TNAME=%%~nxF" )
  if /i not "!TNAME!"=="clearkey-feed.txt" (
    if exist "!TDIR!clearkey-feed.txt" (
      echo Flux filtre detecte -^> clearkey-feed.txt ^(au lieu de !TNAME!^).
      set "TARGETS=!TDIR!clearkey-feed.txt"
    )
  )
)

rem --- Fichier de pages -> TOUJOURS mode page par page + async (1 GET/URL) ---
rem Une liste d'URL est deja ciblee : pas de crawl ni Wayback (sinon tres lent).
set "MODE="
if exist "%TARGETS%" (
  for /f %%n in ('%PY% -c "import sys;print(sum(1 for l in open(sys.argv[1],encoding='utf-8',errors='replace') if l.strip() and not l.lstrip().startswith('#')))" "%TARGETS%"') do set "N=%%n"
  set "MODE=--pages --async"
  echo Liste de !N! URL -^> mode page par page ^(async, 1 requete par URL, sans Wayback^).
)

echo.
echo ============================================================
echo   SECRETS EN CLAIR : ECRAN UNIQUEMENT - NE PAS PARTAGER
echo   Rien n'est ecrit sur disque. Ferme cette fenetre apres.
echo ============================================================
echo.
set "SUB="
set /p "WANTSUB=Explorer aussi les sous-domaines via crt.sh ? (oui/non) [non] "
if /i "!WANTSUB!"=="oui" set "SUB=--expand-subdomains"
if /i "!WANTSUB!"=="o"   set "SUB=--expand-subdomains"
set "PYTHONPATH=."
%PY% -m clearkey %TARGETS% %MODE% --thorough %SUB% --show-secrets --i-own-these-assets
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
