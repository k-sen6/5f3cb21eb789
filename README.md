# USB-KILLER v3.0

[![Version](https://img.shields.io/badge/version-3.0-brightgreen.svg)](https://github.com/k-sen6/5f3cb21eb789)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey.svg)]()
[![Python](https://img.shields.io/badge/python-3.6%2B-blue.svg)]()
[![PowerShell](https://img.shields.io/badge/powershell-5.0%2B-blue.svg)]()

> **Herramienta portatil de eliminacion del malware Duplicador Windows / ConfuserEx.**  
> Escanea y elimina en segundos el virus que se replica en USBs creando `[carpeta].exe` + `Unhide Files.bat` en cada subcarpeta.

---

## Tabla de Contenidos

- [El Virus](#el-virus)
- [Como funciona](#como-funciona)
- [Instalacion / Descarga](#instalacion--descarga)
- [Uso rapido](#uso-rapido)
- [Opciones del menu (Windows .bat)](#opciones-del-menu-windows-bat)
- [Uso avanzado (PowerShell)](#uso-avanzado-powershell)
- [Uso en Linux (Python)](#uso-en-linux-python)
- [Opciones de linea de comandos](#opciones-de-linea-de-comandos)
- [Proteccion automatica](#proteccion-automatica)
- [Preguntas frecuentes](#preguntas-frecuentes)
- [License](#license)

---

## El Virus

| Atributo | Valor |
|---|---|
| **Nombre** | Trojan.MSIL/Dnoper / ConfuserEx USB Worm |
| **Clasificacion** | Trojan.Win32.Duplicador |
| **SHA256** | `5f3cb21eb789ea23f470556c733a1dc2e47999daaf33339921db980e4942fa39` |
| **GUID** | `87b43f01-0b5e-49b6-8de4-7563e84fd71e` |
| **Packer** | ConfuserEx v1.0.0 (LZMA) |
| **Falso nombre** | `Windows Explorer.exe` |
| **Falsa descripcion** | "Windows File Management Optimizer" |
| **Framework** | .NET 4.5 |

### Como se propaga

```
USB limpia
  |
  |- Se conecta a PC infectada
  |- Virus.exe se ejecuta automaticamente
  |
  |- Para cada carpeta en la USB:
  |   - Oculta la carpeta real (attrib +h +s)
  |   - Crea [carpeta].exe (copia del virus)
  |   - Crea Unhide Files.bat (enganio visual)
  |
  |- USB queda infectada
  |- En otra PC, la victima ve los .exe con icono de carpeta
  |- Al hacer clic, el virus se ejecuta en la nueva PC
```

### Unhide Files.bat

El `Unhide Files.bat` que aparece en cada carpeta NO es un antivirus. Es un archivo de 423 KB que:
- Ejecuta `attrib * -h -s /d` para mostrar las carpetas ocultas
- Muestra mensajes falsos de "exito" para engañar a la victima
- Contiene 418 KB de basura binaria al final (para hacerse pasar por herramienta legitima)

> **Reporte tecnico completo**: [docs/REPORT.md](docs/REPORT.md)

---

## Como funciona

USB-KILLER usa un motor de escaneo de **3 niveles**:

| Nivel | Metodo | Velocidad | Que busca |
|---|---|---|---|
| **1** | Patron por carpeta | ⚡ Segundos | `[carpeta].exe` + `Unhide Files.bat` en cada subcarpeta |
| **2** | Glob por extension | 🔵 Minutos | `.exe`, `.bat`, `.inf`, `.lnk` con filtro por tamano y hash |
| **3** | rglob completo (--slow) | 🐢 Lento | Escaneo exhaustivo de todo el disco |

En modo rapido (default), si el Nivel 1 detecta el patron, salta directamente a la eliminacion.

---

## Instalacion / Descarga

### Opcion 1: Solo Windows (PowerShell, 0 dependencias)
1. Descarga la carpeta completa del repositorio
2. Abre `USB_KILLER.bat` o `USB_KILLER_AUTO.bat`
3. No necesita Python ni ninguna instalacion

### Opcion 2: Windows + Python (para escaneo con YARA)
```batch
pip install yara-python
python usb_killer.py --scan E: --clean --yes
```

### Opcion 3: Linux
```bash
python3 usb_killer.py --scan /media/usb --clean --yes
```

---

## Uso rapido

### En Windows (1 tecla)

```batch
1. Conecta la USB-KILLER a la PC
2. Abre USB_KILLER_AUTO.bat
3. Presiona 1
4. Listo
```

### En Linux

```bash
python3 usb_killer.py --all --clean --yes
```

---

## Opciones del menu (Windows .bat)

| Opcion | Descripcion |
|---|---|
| **1** | Escanear USB (solo deteccion, no modifica nada) |
| **2** | **Limpiar USBs** (recomendado: rapido, elimina todo automaticamente) |
| **3** | **Limpiar PC completa** (disco duro + USBs + registro + startup) |
| **4** | Matar procesos maliciosos (si el virus esta corriendo) |
| **5** | Vacunar USB (crea carpeta autorun.inf inmune) |
| **6** | Modo MONITOR (escucha USBs en tiempo real) |
| **7** | Restaurar cuarentena |
| **8** | Ayuda |
| **9** | **LIMPIEZA RAPIDA 1 TECLA** (todas las USBs automatico) |

---

## Uso avanzado (PowerShell)

```powershell
# Limpiar todas las USBs (rapido)
.\USB_KILLER.ps1 -All -Clean -Yes -Fast

# Limpiar una unidad especifica
.\USB_KILLER.ps1 -Scan "E:" -Clean -Yes

# Escaneo profundo del sistema
.\USB_KILLER.ps1 -All -Clean -Yes -Deep -Slow

# Solo detectar (no eliminar)
.\USB_KILLER.ps1 -All

# Modo monitor (escucha USBs)
.\USB_KILLER.ps1 -Watch

# Vacunar una unidad
.\USB_KILLER.ps1 -Vaccine "E:"

# Matar procesos
.\USB_KILLER.ps1 -Kill

# Cuarentena (mover en vez de eliminar)
.\USB_KILLER.ps1 -All -Clean -Quarantine

# Restaurar cuarentena
.\USB_KILLER.ps1 -Restore
```

---

## Uso en Linux (Python)

```bash
# Escaneo rapido de una unidad
python3 usb_killer.py --scan /media/usb

# Limpiar todas las USBs
python3 usb_killer.py --all --clean --yes

# Limpiar una unidad especifica
python3 usb_killer.py --scan /media/usb --clean --yes

# Escaneo profundo (mas lento, mas completo)
python3 usb_killer.py --scan /media/usb --clean --slow

# Solo vacunar
python3 usb_killer.py --vaccine /media/usb

# Modo monitor
python3 usb_killer.py --watch

# Escaneo individual de un archivo
python3 usb_killer.py --scan ruta/al/virus.exe
```

---

## Opciones de linea de comandos

| Parametro | Descripcion |
|---|---|
| `--scan / --s RUTA` | Ruta a escanear |
| `--all / -a` | Todas las unidades removibles |
| `--clean / -c` | Eliminar amenazas automaticamente |
| `--quarantine / -q` | Mover a cuarentena en vez de eliminar |
| `--deep / -d` | Escaneo profundo (incluye sistema) |
| `--fast / -f` | Solo Nivel 1 (mas rapido) |
| `--slow` | Incluir Nivel 3 (lento pero completo) |
| `--vaccine / -v RUTA` | Solo vacunar una unidad |
| `--watch / -w` | Modo monitor en tiempo real |
| `--kill / -k` | Solo matar procesos |
| `--restore / -r` | Restaurar cuarentena |
| `--yes / -y` | No preguntar confirmacion |
| `--log / -l ARCHIVO` | Archivo de log personalizado |

---

## Proteccion automatica

Para que la PC se proteja sola sin que toques nada:

```batch
1. Abre INSTALL_AUTO.bat como Administrador
2. Selecciona opcion 1: "Instalar proteccion automatica"
3. Se crea una tarea en Windows que:
   - Se inicia al encender la PC
   - Corre en segundo plano (sin ventana)
   - Escanea y limpia cualquier USB que conectes
   - Consume ~10 MB de RAM
```

Para desinstalar: `INSTALL_AUTO.bat` > opcion 2.

---

## Preguntas frecuentes

### ¿Es seguro conectar mi USB limpia a una PC infectada?

No. El virus se copia automaticamente en cuanto abres la USB en el explorador de Windows. Solucion:
1. Conecta la USB-KILLER a la PC infectada
2. Ejecuta opcion 3 (limpieza profunda) para limpiar la PC
3. Despues ejecuta opcion 2 para limpiar y vacunar las USBs

### ¿La vacuna (carpeta autorun.inf) protege contra este virus?

Parcialmente. La carpeta `autorun.inf` impide que virus viejos se auto-ejecuten al conectar la USB, pero el Duplicador Windows no usa autorun: se replica al abrir la USB manualmente.

### ¿El `Unhide Files.bat` es un antivirus?

No. Es parte del engaño del virus. Solo muestra las carpetas ocultas y da una falsa sensacion de haber "arreglado" el problema.

### ¿USB-KILLER borra mis datos personales?

No. Solo elimina archivos que coinciden con las firmas del virus (SHA256, GUID, tamaño). Tus fotos, videos, documentos y demas archivos NO son modificados.

### ¿Funciona en cualquier version de Windows?

Si. Funciona en Windows 7, 8, 10 y 11. Requiere PowerShell 5.0+ (viene instalado por defecto).

### ¿Puedo llevarlo en una USB a casa de un amigo?

Si. Copia toda la carpeta a una USB. Cuando llegues, abres `USB_KILLER_AUTO.bat` y presionas 1.

---

## Compilar a .exe (opcional)

Si quieres un solo archivo `.exe` que funcione sin Python ni PowerShell:

```batch
pip install pyinstaller
pyinstaller --onefile --noconsole --name "USB-KILLER" usb_killer.py
```

O ejecuta `COMPILAR.bat`

---

## Estructura del proyecto

```
usb-killer/
├── USB_KILLER.bat          Menu interactivo para Windows
├── USB_KILLER_AUTO.bat     Menu minimo (1 tecla)
├── USB_KILLER.ps1          Script PowerShell (0 dependencias)
├── usb_killer.py           Script Python completo
├── INSTALL_AUTO.bat        Instala proteccion automatica
├── COMPILAR.bat            Compila Python a .exe
├── README.md               Este archivo
├── LICENSE                 MIT License
├── signatures/
│   ├── confuserex.yar      Reglas YARA
│   ├── hashes.csv          Hashes SHA256 conocidos
│   └── patterns.json       Patrones de deteccion
├── docs/
│   └── REPORT.md           Reporte tecnico del malware
├── quarantine/             Archivos en cuarentena
└── restored/               Archivos restaurados
```

---

## License

[MIT](LICENSE)

---

**Creado por [k-sen6](https://github.com/k-sen6)**  
Si este proyecto te fue util, considera dejar una estrella ⭐
