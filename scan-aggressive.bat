@echo off
rem ==========================================================================
rem  Lanceur clearkey OFFENSIF (mode --aggressive) pour Windows.
rem
rem  /!\ Ce lanceur lance des ATTAQUES ACTIVES (fuzzing/DAST Nuclei : SQLi/XSS/
rem      SSTI, sondes intrusives, essais d'identifiants ; enumeration agressive
rem      WPScan + brute force de connexion si une wordlist est fournie).
rem      A n'utiliser QUE sur TES PROPRES actifs, avec autorisation.
rem
rem  Pour un scan normal (lecture seule + outils en mode doux), utilise scan.bat.
rem ==========================================================================
setlocal enabledelayedexpansion
cd /d "%~dp0"

where python >nul 2>&1 && (set "PY=python") || (set "PY=py")

echo ==========================================================================
echo   clearkey - MODE OFFENSIF (--aggressive)
echo   Attaques actives : Nuclei DAST/intrusive + WPScan enumeration/brute force.
echo   Uniquement sur TES actifs, avec autorisation.
echo ==========================================================================
echo.

rem --- Cibles : arguments, sinon on DEMANDE le fichier .txt des URL ----------
set "TARGETS=%*"
if "%TARGETS%"=="" (
  set "FILE=urls.txt"
  set /p "FILE=Chemin du fichier .txt contenant les URL (une par ligne) [urls.txt] : "
  set "FILE=!FILE:"=!"
  if not exist "!FILE!" ( echo Fichier introuvable : !FILE! & pause & exit /b 1 )
  set "TARGETS=!FILE!"
)

rem --- Confirmation de propriete (obligatoire pour le mode offensif) ---------
set /p "OWN=Confirmes-tu auditer TES propres actifs, avec autorisation ? (oui/non) "
if /i "%OWN%"=="oui" goto ok
if /i "%OWN%"=="o"   goto ok
if /i "%OWN%"=="yes" goto ok
if /i "%OWN%"=="y"   goto ok
echo Annule. & pause & exit /b 1
:ok

rem --- Wordlist de brute force WPScan (proposee par defaut) ------------------
rem Depose tes listes dans %USERPROFILE%\wordlists\ : le wrapper Docker les monte
rem en /wordlists dans le conteneur WPScan (voir README). Le defaut ci-dessous
rem suppose un fichier %USERPROFILE%\wordlists\passwords.txt ; tape - pour aucun.
set "BF="
set "PWLIST=/wordlists/passwords.txt"
set /p "PWLIST=Wordlist WPScan [Entree=/wordlists/passwords.txt ; - pour aucun] : "
set "PWLIST=!PWLIST:"=!"
if /i not "!PWLIST!"=="-" if not "!PWLIST!"=="" (
  set "USERS=admin"
  set /p "USERS=Compte(s) a forcer [admin] : "
  if "!USERS!"=="" set "USERS=admin"
  set "BF=--wpscan-passwords "!PWLIST!" --wpscan-usernames "!USERS!""
)

rem --- Rappel (non bloquant) : outils externes -------------------------------
where nuclei >nul 2>&1 || echo Note : 'nuclei' introuvable dans le PATH - installez-le pour l'activer.
where wpscan >nul 2>&1 || echo Note : 'wpscan' introuvable dans le PATH - installez-le pour l'activer.
where trufflehog >nul 2>&1 || echo Note : 'trufflehog' introuvable dans le PATH - installez-le pour l'activer.

rem --- Flux filtre clearkey s'il existe a cote du fichier choisi -------------
if exist "%TARGETS%" (
  for %%F in ("%TARGETS%") do ( set "TDIR=%%~dpF" & set "TNAME=%%~nxF" )
  if /i not "!TNAME!"=="clearkey-feed.txt" (
    if exist "!TDIR!clearkey-feed.txt" (
      echo Flux filtre detecte -^> clearkey-feed.txt ^(au lieu de !TNAME!^).
      set "TARGETS=!TDIR!clearkey-feed.txt"
    )
  )
)

for /f %%i in ('%PY% -c "import datetime;print(datetime.datetime.now().strftime('%%Y%%m%%d-%%H%%M%%S'))"') do set "STAMP=%%i"
set "OUT=resultats\%STAMP%"

rem --- Liste d'URL -> mode page par page + async ----------------------------
set "MODE="
if exist "%TARGETS%" (
  set "MODE=--pages --async"
  echo Liste d'URL -^> mode page par page ^(async, 1 requete par URL^).
)

set "SUB="
set /p "WANTSUB=Explorer aussi les sous-domaines via crt.sh ? (oui/non) [non] "
if /i "!WANTSUB!"=="oui" set "SUB=--expand-subdomains"
if /i "!WANTSUB!"=="o"   set "SUB=--expand-subdomains"

rem --- Timeouts eleves : DAST et brute force sont lents ----------------------
set "PYTHONPATH=."
%PY% -m clearkey %TARGETS% %MODE% --thorough %SUB% --check-live --aggressive ^
  --nuclei-timeout 1800 --wpscan-timeout 1800 %BF% ^
  --i-own-these-assets --out-dir "%OUT%"
set "RC=%ERRORLEVEL%"

if exist "%OUT%\rapport.html" (
  start "" "%OUT%\rapport.html"
  start "" "%OUT%"
)
echo.
pause
exit /b %RC%
