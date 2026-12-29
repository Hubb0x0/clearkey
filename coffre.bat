@echo off
rem Lanceur "coffre" clearkey (Windows) : ecrit les secrets dans un COFFRE CHIFFRE.
rem   - un fichier .ckv protege par un mot de passe que TU choisis ;
rem   - rien n'est lisible dans ce fichier sans le mot de passe ;
rem   - les secrets s'affichent aussi a l'ecran (comme reveler.bat) ;
rem   - relisible plus tard avec :  ouvrir-coffre.bat "resultats\coffre-....ckv"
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
set "MODE="
if exist "%TARGETS%" (
  set "MODE=--pages --async"
  echo Liste d'URL -^> mode page par page ^(async, 1 requete par URL, sans Wayback^).
)

rem --- Chemin du coffre : resultats\coffre-<horodatage>.ckv ------------------
if not exist "resultats" mkdir "resultats"
for /f %%t in ('%PY% -c "import time;print(int(time.time()))"') do set "TS=%%t"
set "VAULT=resultats\coffre-!TS!.ckv"

echo.
echo ============================================================
echo   COFFRE CHIFFRE : !VAULT!
echo   Tu choisiras un mot de passe (demande 2 fois, invisible a l'ecran).
echo   GARDE-le : sans lui, le coffre est IRRECUPERABLE.
echo ============================================================
echo.
set "SUB="
set /p "WANTSUB=Explorer aussi les sous-domaines via crt.sh ? (oui/non) [non] "
if /i "!WANTSUB!"=="oui" set "SUB=--expand-subdomains"
if /i "!WANTSUB!"=="o"   set "SUB=--expand-subdomains"
set "PYTHONPATH=."
%PY% -m clearkey %TARGETS% %MODE% --thorough %SUB% --show-secrets --vault "!VAULT!" --i-own-these-assets
set "RC=%ERRORLEVEL%"
echo.
echo Pour rouvrir ce coffre plus tard :  ouvrir-coffre.bat "!VAULT!"
echo.
pause
exit /b %RC%
