@echo off
title USB-KILLER v3.0 - Instalar proteccion automatica
chcp 65001 >nul

:: ============================================
:: INSTALL_AUTO.bat
:: Instala un servicio de proteccion automatica
:: que escanea y limpia cualquier USB conectada.
:: ============================================

:check_admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo Se requieren permisos de administrador.
    echo Haz clic derecho y selecciona "Ejecutar como administrador".
    echo.
    pause
    exit /b
)

:menu
cls
echo ========================================
echo  Instalar proteccion automatica USB
echo ========================================
echo.
echo  Esto instalara una tarea en Windows que:
echo.
echo  - Se inicia automaticamente al encender la PC
echo  - Corre en segundo plano (sin ventana visible)
echo  - Escanea y limpia cualquier USB que conectes
echo  - Notifica cuando limpia una USB
echo  - Consume ~10MB de RAM
echo.
echo  1. Instalar proteccion automatica
echo  2. Desinstalar proteccion
echo  3. Probar ahora (sin instalar)
echo  0. Salir
echo.
set /p opt="Opcion: "

if "%opt%"=="1" goto install
if "%opt%"=="2" goto uninstall
if "%opt%"=="3" goto test
if "%opt%"=="0" exit /b
goto menu

:install
echo.
echo Instalando proteccion automatica...
schtasks /create /tn "USB-KILLER_Protection" /tr "powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -File \"%~dp0USB_KILLER.ps1\" -Watch -Log \"%~dp0watch.log\"" /sc onlogon /ru "%USERNAME%" /f >nul 2>&1
if %errorlevel% equ 0 (
    echo.
    echo [OK] Proteccion instalada correctamente.
    echo      Se iniciara al proximo inicio de sesion.
    echo.
    echo Para iniciarla ahora sin reiniciar:
    echo   schtasks /run /tn "USB-KILLER_Protection"
    echo.
) else (
    echo [ERROR] No se pudo instalar la tarea.
)
pause
goto menu

:uninstall
echo.
echo Desinstalando proteccion automatica...
schtasks /delete /tn "USB-KILLER_Protection" /f >nul 2>&1
if %errorlevel% equ 0 (
    echo [OK] Proteccion desinstalada.
) else (
    echo [INFO] No habia proteccion instalada.
)
pause
goto menu

:test
echo.
echo Iniciando modo monitor (ventana oculta)...
echo.
echo  Conecta una USB y veras la notificacion.
echo  Para detener: cierra la ventana PowerShell
echo  o presiona Ctrl+C en esta ventana.
echo.
start /min powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -Watch -Log "%~dp0watch_test.log"
echo [OK] Monitor iniciado en segundo plano.
echo     Revisa: %~dp0watch_test.log
echo.
pause
goto menu
