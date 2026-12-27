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

rem --- Cibles : arguments, sinon urls.txt, sinon on demande ------------------
set "TARGETS=%*"
if "%TARGETS%"=="" (
  if exist urls.txt (
    set "TARGETS=urls.txt"
    echo Lecture de urls.txt
  ) else (
    set /p "TARGETS=URL(s) a scanner (separees par un espace) : "
  )
)
if "%TARGETS%"=="" ( echo Aucune URL. & pause & exit /b 1 )

rem --- Confirmation de propriete (--check-live envoie TES cles aux fournisseurs)
set /p "OWN=Confirmes-tu auditer TES propres actifs ? (oui/non) "
if /i "%OWN%"=="oui" goto ok
if /i "%OWN%"=="o"   goto ok
if /i "%OWN%"=="yes" goto ok
if /i "%OWN%"=="y"   goto ok
echo Annule. & pause & exit /b 1
:ok

rem --- Horodatage fiable via Python ------------------------------------------
for /f %%i in ('%PY% -c "import datetime;print(datetime.datetime.now().strftime('%%Y%%m%%d-%%H%%M%%S'))"') do set "STAMP=%%i"
set "OUT=resultats\%STAMP%"

set "PYTHONPATH=."
%PY% -m clearkey %TARGETS% --check-live --i-own-these-assets --out-dir "%OUT%"
set "RC=%ERRORLEVEL%"

if exist "%OUT%\rapport.html" (
  start "" "%OUT%\rapport.html"
  start "" "%OUT%"
)
echo.
pause
exit /b %RC%
