╔══════════════════════════════════════════════════════╗
║              USB-KILLER v3.0                          ║
║   Eliminacion ultrarrápida de malware USB             ║
║   Target: Duplicador Windows / ConfuserEx Malware     ║
╚══════════════════════════════════════════════════════╝


NOVEDADES v3.0
===============
  🚀 Motor de 3 niveles (patron → glob → hash)
  🚀 Escanea 2TB en ~1-3 minutos (modo rapido)
  🚀 Multiprocesamiento en Python
  🚀 Salta directorios del sistema ($RECYCLE.BIN, System Volume)
  🚀 Pre-filtro por tamaño antes de leer archivos
  🚀 Nivel 1: patron [carpeta].exe en segundos
  🚀 Nivel 2: glob por extensiones con filtro inteligente
  🚀 Nivel 3: rglob completo (solo con --slow)


QUE HACE USB-KILLER?
=====================
Escanea y ELIMINA por completo el malware "Duplicador Windows"
(ConfuserEx) de USBs y PCs Windows. Incluye:

  ✅ ELIMINA permanentemente todos los .exe virales
  ✅ ELIMINA todos los Unhide Files.bat
  ✅ Restaura carpetas ocultas por el malware
  ✅ Crea VACUNA (carpeta autorun.inf inmune)
  ✅ Mata procesos del malware en ejecucion
  ✅ Limpia el registro de Windows (RUN)
  ✅ Limpia la carpeta STARTUP
  ✅ Modo monitor en tiempo real


INSTRUCCIONES RAPIDAS
======================

EN WINDOWS (sin instalar nada):
  1. Conecta la USB a la PC
  2. Haz doble clic en USB_KILLER.bat
  3. Opcion 2: escanear y eliminar (rapido, ~1-3min por 2TB)
  4. Opcion 3: escaneo profundo del sistema completo

EN LINUX (mas seguro, mas rapido):
  python3 usb_killer.py --scan /media/usb --clean --yes
  python3 usb_killer.py --all --clean --yes       # todas USBs
  python3 usb_killer.py --vaccine /media/usb       # solo vacunar
  python3 usb_killer.py --watch                    # modo monitor


OPCIONES DEL MENU (.bat)
=========================
  1. Escanear USB (solo deteccion)   - No modifica nada
  2. Escanear y ELIMINAR USB         - Elimina automaticamente
  3. Escaneo PROFUNDO + eliminar     - Escanea PC + USB (lento)
  4. Matar procesos maliciosos       - Solo mata procesos
  5. Vacunar USB                     - Crea carpeta autorun.inf
  6. Modo MONITOR                    - Escucha USBs en tiempo real
  7. Restaurar cuarentena            - Recupera archivos


QUE DETECTA?
=============
  - SHA256: 5f3cb21eb789ea23f470556c733a1dc2e47999daaf33339921db980e4942fa39
  - GUID:   87b43f01-0b5e-49b6-8de4-7563e84fd71e
  - Size:   373,248 bytes (373KB) del virus exacto
  - Range:  300KB - 600KB (sospechosos)
  - Strings: "Windows File Management Optimizer", "ConfuserEx v1.0.0"
  - Bat:    "Unhide Files.bat" (cualquier tamaño)
  - Hash de Unhide: e48dec83f6b58af0e24e9a719b52f6b24748f35dc66bf6c4aad75eea6c9b16bc


VACUNA
======
Crea una carpeta "autorun.inf" en la raiz de la USB.
Esto impide que el malware cree su propio autorun.inf
(Windows no permite sobrescribir una carpeta con un archivo).


SEGURIDAD
=========
  - Los archivos se ELIMINAN permanentemente (modo clean)
  - Puedes usar --quarantine para mover a cuarentena
  - Puedes restaurar desde cuarentena con --restore
  - El log registra TODO lo que se hace


ESTRUCTURA
===========
  usb-killer/
  ├── USB_KILLER.bat          Menu interactivo para Windows
  ├── USB_KILLER.ps1          Script PowerShell (0 dependencias)
  ├── usb_killer.py           Script Python completo
  ├── README.txt              Este archivo
  ├── signatures/
  │   ├── confuserex.yar      Reglas YARA
  │   ├── hashes.csv          Hashes SHA256
  │   └── patterns.json       Patrones de deteccion
  ├── quarantine/             Archivos en cuarentena
  └── restored/               Archivos restaurados
