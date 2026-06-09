@echo off
title COMPILAR USB-KILLER v3.0 a .exe
chcp 65001 >nul

:: ============================================
:: COMPILA usb_killer.py a un solo .exe
:: Requiere Python + PyInstaller instalados
:: El .exe pesa ~8-15MB pero funciona en
:: cualquier PC Windows sin Python
:: ============================================

echo.
echo ========================================
echo  COMPILAR USB-KILLER v3.0 a .EXE
echo ========================================
echo.
echo REQUISITOS:
echo   pip install pyinstaller
echo.
echo El .exe se creara en la carpeta:
echo   dist\USB-KILLER.exe
echo.
pause

echo.
echo Instalando PyInstaller...
pip install pyinstaller

echo.
echo Compilando...
pyinstaller --onefile --noconsole --name "USB-KILLER" --icon NUL --add-data "signatures;signatures" --distpath . usb_killer.py

echo.
echo ========================================
echo  COMPILADO CON EXITO!
echo  Archivo: USB-KILLER.exe
echo  (sin Python, funciona en cualquier PC)
echo ========================================
echo.
echo Para usarlo:
echo   USB-KILLER.exe --scan E: --clean --yes
echo   USB-KILLER.exe --all --clean --yes
echo.
pause
