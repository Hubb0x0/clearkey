@echo off
rem Rouvre un COFFRE CHIFFRE clearkey (.ckv) et affiche son contenu a l'ecran.
rem   - demande le mot de passe choisi a la creation (invisible a l'ecran) ;
rem   - rien n'est ecrit en clair sur le disque : affichage uniquement ;
rem   - ne partage pas cet affichage.
rem Usage :  ouvrir-coffre.bat "resultats\coffre-1234567890.ckv"
setlocal enabledelayedexpansion
cd /d "%~dp0"

where python >nul 2>&1 && (set "PY=python") || (set "PY=py")

set "VAULT=%~1"
if "%VAULT%"=="" (
  set /p "VAULT=Chemin du coffre (.ckv) : "
  set "VAULT=!VAULT:"=!"
)
if not exist "%VAULT%" ( echo Coffre introuvable : %VAULT% & pause & exit /b 1 )

echo.
echo ============================================================
echo   OUVERTURE DU COFFRE : %VAULT%
echo   Secrets a l'ecran uniquement - ne partage pas l'affichage.
echo ============================================================
echo.
set "PYTHONPATH=."
%PY% -m clearkey --ouvrir-coffre "%VAULT%"
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
