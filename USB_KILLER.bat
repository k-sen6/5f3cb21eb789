@echo off
title USB-KILLER v3.0 - Eliminacion ultrarrápida de Malware USB
chcp 65001 >nul

:menu
cls
echo.
echo ========================================
echo       USB-KILLER v3.0
echo   Eliminacion ultrarrápida de malware USB
echo ========================================
echo.
echo Target: Duplicador Windows / ConfuserEx
echo.
echo 1. Escanear USB (solo deteccion)
echo 2. Limpiar USBs (rapido, ~1-3min por 2TB)
echo 3. LIMPIAR PC COMPLETA (disco duro + USBs + registro)
echo 4. Matar procesos maliciosos
echo 5. Vacunar USB (previene reinfeccion)
echo 6. Modo MONITOR (escucha USBs)
echo 7. Restaurar cuarentena
echo 8. AYUDA
echo 9. LIMPIEZA RAPIDA 1 TECLA (todas las USBs)
echo 0. Salir
echo.

set /p opt="Opcion: "

if "%opt%"=="1" goto scan
if "%opt%"=="2" goto clean
if "%opt%"=="3" goto deep
if "%opt%"=="4" goto kill
if "%opt%"=="5" goto vaccine
if "%opt%"=="6" goto watch
if "%opt%"=="7" goto restore
if "%opt%"=="8" goto help
if "%opt%"=="9" goto auto
if "%opt%"=="0" exit /b
goto menu

:scan
cls
echo ========================================
echo   MODO DETECCION (solo escanea)
echo ========================================
set /p drive="Unidad (ej: E: ) o dejar vacio para todas: "
echo.
echo RECOMENDACION: usar Fast para discos grandes (>500GB)
echo.
echo Elegir modo: (R)apido (default) / (P)rofundos
set /p mode_opt="[R/p]: "
if /i "%mode_opt%"=="P" (
    set fast_flag=-Deep
) else (
    set fast_flag=-Fast
)
echo.
if "%drive%"=="" (
    powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" %fast_flag% -Log "%~dp0scan_log.txt"
) else (
    if exist "%drive%\" (
        powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" %fast_flag% -Scan "%drive%" -Log "%~dp0scan_log.txt"
    ) else (
        echo Unidad no encontrada: %drive%
        pause
        goto menu
    )
)
pause
goto menu

:clean
cls
echo ========================================
echo   MODO ELIMINACION COMPLETO
echo ========================================
echo IMPORTANTE: Se eliminaran TODAS las amenazas
echo permanentemente.
echo.
set /p drive="Unidad (ej: E: ) o dejar vacio para todas: "
echo.
echo Elegir modo: (R)apido (default) / (P)rofundos
set /p mode_opt="[R/p]: "
if /i "%mode_opt%"=="P" (
    set fast_flag=-Deep
) else (
    set fast_flag=-Fast
)
echo.
if "%drive%"=="" (
    powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -Clean -Yes %fast_flag% -Log "%~dp0clean_log.txt"
) else (
    if exist "%drive%\" (
        powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -Clean -Yes %fast_flag% -Scan "%drive%" -Log "%~dp0clean_log.txt"
    ) else (
        echo Unidad no encontrada: %drive%
        pause
        goto menu
    )
)
pause
goto menu

:deep
cls
echo ========================================
echo   ESCANEO PROFUNDO + ELIMINACION
echo ========================================
echo Escanea: APPDATA, TEMP, SYSTEM32, STARTUP,
echo unidades removibles, con Nivel 3 (lento).
echo.
powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -Clean -Yes -Deep -Slow -Log "%~dp0deep_log.txt"
pause
goto menu

:kill
cls
echo ========================================
echo   MATAR PROCESOS MALICIOSOS
echo ========================================
powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -Kill -Log "%~dp0kill_log.txt"
pause
goto menu

:vaccine
cls
echo ========================================
echo   VACUNAR USB
echo ========================================
set /p vdrive="Unidad a vacunar (ej: E: ): "
if "%vdrive%"=="" goto vaccine
if exist "%vdrive%\" (
    powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -Vaccine -Scan "%vdrive%" -Log "%~dp0vaccine_log.txt"
) else (
    echo Unidad no encontrada: %vdrive%
)
pause
goto menu

:watch
cls
echo ========================================
echo   MODO MONITOR
echo ========================================
echo El programa se quedara escuchando...
echo Al conectar una USB, la escanea y limpia automaticamente.
echo Presiona Ctrl+C para salir.
echo.
powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -Watch -Log "%~dp0watch_log.txt"
pause
goto menu

:restore
cls
echo ========================================
echo   RESTAURAR CUARENTENA
echo ========================================
powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -Restore -Log "%~dp0restore_log.txt"
pause
goto menu

:auto
cls
echo ========================================
echo   LIMPIEZA RAPIDA - 1 TECLA
echo ========================================
echo Escanea y ELIMINA automaticamente todas las
echo USBs conectadas y las vacuna.
echo.
echo NO requiere configuracion - solo espera.
echo.
powershell.exe -ExecutionPolicy Bypass -File "%~dp0USB_KILLER.ps1" -All -Clean -Yes -Fast -Log "%~dp0auto_log.txt"
echo.
pause
goto menu

:help
cls
echo ========================================
echo            AYUDA USB-KILLER v3.0
echo ========================================
echo.
echo QUE HACE?
echo   Detecta y ELIMINA el malware Duplicador Windows
echo   (ConfuserEx) de USBs y PCs Windows.
echo.
echo FUNCIONES:
echo   - Escanea archivos por SHA256, GUID, strings
echo   - ELIMINA permanentemente (o cuarentena)
echo   - Mata procesos maliciosos
echo   - Limpia registro de Windows (RUN, RUNONCE)
echo   - Limpia carpeta STARTUP
echo   - Elimina tareas programadas maliciosas
echo   - Elimina autorun.inf
echo   - Restaura carpetas ocultas
echo   - Crea VACUNA (carpeta autorun.inf) en USB
echo   - Modo monitor en tiempo real
echo.
echo EJECUCION DIRECTA (PowerShell):
echo   .\USB_KILLER.ps1 -Clean -Yes -Deep
echo   .\USB_KILLER.ps1 -Clean -Scan E: -Yes
echo   .\USB_KILLER.ps1 -Kill
echo   .\USB_KILLER.ps1 -Vaccine -Scan E:
echo   .\USB_KILLER.ps1 -Watch
echo.
echo PARAMETROS:
echo   -Scan RUTA    Especifica unidad/carpeta
echo   -Clean        Elimina permanentemente
echo   -Quarantine   Cuarentena en vez de eliminar
echo   -Deep         Escaneo profundo del sistema
echo   -Kill         Solo mata procesos
echo   -Vaccine      Crea vacuna
echo   -Watch        Modo monitor USB
echo   -Restore      Restaura cuarentena
echo   -Yes          No preguntar
echo.
echo QUE USAR SEGUN TU CASO:
echo.
echo   "Lleve mi USB a una PC y se infecto"
echo     - Opcion 2: Limpiar USBs
echo.
echo   "La PC de mi casa/ trabajo esta infectada"
echo     - Opcion 3: LIMPIAR PC COMPLETA
echo     - Hace un escaneo profundo del disco,
echo       system32, appdata, startup, registro
echo     - Limpia tambien las USBs
echo     - Tarda mas pero es completa
echo.
echo   "Solo quiero vacunar mis USBs"
echo     - Opcion 5: Vacunar
echo.
echo   "Que no se me olvide limpiar"
echo     - Opcion 6: Modo MONITOR
echo     - Se queda escuchando; al conectar una USB,
echo       la limpia automaticamente
echo.
pause
goto menu
