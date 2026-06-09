@echo off
title USB-KILLER v3.0 - MODO AUTO
chcp 65001 >nul

:: ============================================
:: USB-KILLER v3.0 - MODO AUTO
:: Solo conecta la USB donde esta esto, abrelo
:: Presiona 1 y listo - limpia todo automatico
:: ============================================

:menu
cls
echo ========================================
echo    USB-KILLER v3.0 - MODO AUTO
echo    Presiona 1 y listo
echo ========================================
echo.
echo   Que quieres limpiar?
echo.
echo 1. Solo USBs conectadas (rapido)
echo 2. Limpiar TODO (incluye DISCO DURO de esta PC)
echo 3. Solo VACUNAR USBs (previene reinfeccion)
echo    ---
echo 0. Salir
echo.
set /p opt="Opcion: "
if "%opt%"=="1" goto auto_clean
if "%opt%"=="2" goto deep_clean
if "%opt%"=="3" goto vaccine
if "%opt%"=="0" exit /b
goto menu

:auto_clean
cls
echo ========================================
echo  LIMPIANDO TODAS LAS USBs...
echo  NO DESCONECTAR
echo ========================================
echo.
echo  Las USBs conectadas seran escaneadas,
echo  limpiadas y vacunadas.
echo.
powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -All -Clean -Yes -Fast -Log "%~dp0auto_clean_log.txt"
echo.
echo LISTO! Presiona cualquier tecla para salir.
pause >nul
exit /b

:deep_clean
cls
echo ========================================
echo  LIMPIEZA PROFUNDA DEL SISTEMA
echo ========================================
echo.
echo  Esto limpia TODO:
echo  [1] Disco duro de esta PC
echo  [2] USBs conectadas
echo  [3] Carpeta TEMP
echo  [4] Inicio automatico (Startup)
echo  [5] Registro de Windows
echo  [6] Procesos maliciosos
echo  [7] Carpetas ocultas
echo.
echo  CON ESTA OPCION LIMPIAS LA PC INFECTADA
echo  DESDE LA USB KILLER.
echo.
echo  IMPORTANTE: Despues de limpiar, vacuna
echo  esta USB con opcion 1 para protegerla.
echo.
powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -All -Clean -Yes -Deep -Slow -Log "%~dp0deep_clean_log.txt"
echo.
echo LISTO! Presiona cualquier tecla para salir.
pause >nul
exit /b

:vaccine
cls
echo ========================================
echo  VACUNANDO TODAS LAS USBs...
echo ========================================
echo.
echo  Esto crea una carpeta autorun.inf en cada
echo  USB conectada para evitar que el virus
echo  se copie automaticamente.
echo.
powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -All -Clean -Yes -Fast -Log "%~dp0vaccine_log.txt"
echo.
echo LISTO! Presiona cualquier tecla para salir.
pause >nul
exit /b
