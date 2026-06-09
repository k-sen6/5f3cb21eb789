# Reporte Tecnico: Duplicador Windows / ConfuserEx Malware

## Identificacion

| Atributo | Valor |
|---|---|
| **SHA256** | `5f3cb21eb789ea23f470556c733a1dc2e47999daaf33339921db980e4942fa39` |
| **GUID** | `87b43f01-0b5e-49b6-8de4-7563e84fd71e` |
| **Nombre interno** | `Windows Explorer.exe` |
| **Descripcion falsa** | "Windows File Management Optimizer" |
| **Compania falsa** | "Microsoft Corporation" |
| **Packer** | ConfuserEx v1.0.0 (LZMA) |
| **Framework** | .NET 4.5 |
| **Tamano exacto** | 373,248 bytes (373 KB) |
| **Timestamp PE** | 1969-12-31 (stripped/null) |

## Anatomia del ejecutable

### Estructura PE

```
DOS Header
  -> e_lfanew: 128

PE Header
  -> Machine: 0x014c (x86)
  -> Sections: 3
  -> Subsystem: 0x0002 (Windows GUI)

Secciones:
  .text  -> RVA: 0x2000  Tamano: 344,292 bytes  (92% del archivo)
  .rsrc  -> RVA: 0x58000 Tamano: 2,656 bytes     (recurso "koi")
  .reloc -> RVA: 0x5a000 Tamano: 12 bytes         (minimo)
```

### Payload LZMA

El archivo contiene un payload LZMA comprimido en el offset `0x1E204` (123,908).  
ConfuserEx v1.0.0 empaqueta y comprime el .NET assembly original, que se descomprime en memoria al ejecutarse.

### Strings detectados

- `Windows File Management Optimizer`
- `Windows Explorer.exe`
- `ConfuserEx v1.0.0`
- `ConfusedByAttribute`
- `koi` (nombre del recurso embebido)
- `GCHandle`, `GCHandleType` (patrones ConfuserEx)

## Comportamiento

Una vez ejecutado, el virus:

1. **Oculta todas las carpetas** del dispositivo removible usando atributos `HIDDEN + SYSTEM`
2. **Se replica** en cada subcarpeta creando `[nombre_de_carpeta].exe`
3. **Agrega** un archivo `Unhide Files.bat` en cada subcarpeta (trampa visual)
4. **Propagacion**: Al conectar la USB a otra PC, la victima ve las carpetas como "vacias" y ejecuta el `.exe` pensando que es la carpeta

### Diagrama de infeccion

```
USB limpia
  |
  |- Se conecta a PC infectada
  |- Windows muestra las carpetas
  |- Virus.exe se ejecuta (ConfuserEx descomprime payload)
  |
  |- Para cada subcarpeta:
  |   |- Oculta la carpeta real
  |   |- Crea [carpeta].exe (copia del virus)
  |   |- Crea Unhide Files.bat
  |
  |- USB queda infectada
  |- Al abrir la USB en otra PC:
  |   |- La victima ve [carpeta].exe (icono de carpeta)
  |   |- Al hacer clic, el virus se ejecuta en la nueva PC
  v
  Ciclo se repite
```

## Unhide Files.bat

### Datos

| Atributo | Valor |
|---|---|
| **SHA256** | `e48dec83f6b58af0e24e9a719b52f6b24748f35dc66bf6c4aad75eea6c9b16bc` |
| **Tamano** | 423,248 bytes (423 KB) |
| **Script real** | ~5,600 bytes (el resto es basura binaria) |
| **Sha256 del script puro** | No aplica (archivo binario con batch incrustado) |
| **Inicio** | `@echo off` |
| **Comando clave** | `attrib * -h -s /d` |

### Analisis

El archivo es un **batch polimorfo**: empieza como script `.bat` valido pero tiene `423 KB` de basura binaria aleatoria al final. El script real es apenas el primer ~5% del archivo.

```batch
@echo off
if exist rundll32 (
    attrib * -s /d > nul
    attrib * -h /d > nul
    attrib * -h -s /d > nul
    set sg=%time:~0,5%
    find "%sg%" j
    if not %errorlevel%==0 (
        if exist true execute_binary{kswievqjldqydgrnwrhk...}  :: ruido
        cls
        color c
        dir
        ping 127.0.0.1 -n 2 > nul
        ...
        echo All hidden files have been fixed now.
        echo %sg% > j
        pause
        exit
    )
)
```

### Mecanismo

- Usa `execute_binary{...}` con cadenas aleatorias como ofuscacion visual
- Escribe un archivo `j` con timestamp para no mostrar el mensaje mas de una vez
- Cambia color de consola (rojo/verde) para dar apariencia de herramienta legitima
- El proposito real es SOLO ejecutar `attrib * -h -s /d` para mostrar las carpetas ocultas

### Proposito real

El "Unhide Files.bat" NO es un limpiador. Es parte del engaño:
1. El virus oculta las carpetas
2. La victima ve los `.bat` y los `.exe`
3. Al ejecutar el `.bat`, "aparecen" las carpetas de nuevo
4. La victima piensa que el `.bat` las recupero
5. Pero el virus ya se copio y sigue activo

## IoCs (Indicators of Compromise)

### Hashes

| Archivo | SHA256 | Tamano |
|---|---|---|
| virus.exe | `5f3cb21eb789ea23f470556c733a1dc2e47999daaf33339921db980e4942fa39` | 373,248 |
| Unhide Files.bat | `e48dec83f6b58af0e24e9a719b52f6b24748f35dc66bf6c4aad75eea6c9b16bc` | 423,248 |

### GUID

- `87b43f01-0b5e-49b6-8de4-7563e84fd71e`

### Strings maliciosos

```text
Windows File Management Optimizer
Windows Explorer.exe
ConfuserEx v1.0.0
ConfusedByAttribute
!Windows File Management Optimizer
execute_binary{
koi
```

### Nombres de archivo sospechosos

```text
[nombre_de_carpeta].exe    (coincide exactamente con el nombre de la carpeta que lo contiene)
Unhide Files.bat            (siempre junto al .exe)
```

### Tamanos sospechosos

- Exacto: **373,248 bytes** (el .exe)
- Rango: **300,000 - 600,000 bytes** (heuristica)
- Unhide: **423,248 bytes** (varia ligeramente)

### Behaviorales

- Las carpetas aparecen como ocultas (attrib +h +s)
- Cada carpeta tiene un .exe con su mismo nombre
- Cada carpeta tiene un `Unhide Files.bat`

## Caso real: Disco de 2TB

Estadistica real de un disco externo de 2TB infectado:

| Metrica | Valor |
|---|---|
| Total virus.exe encontrados | **279** |
| Total Unhide Files.bat | **279** |
| Total amenazas | **558** |
| Datos personales | ~1.4 TB (videos, documentos, ISOs) |
| Tiempo de escaneo (Nivel 1) | **14.3 segundos** |
| Tiempo de escaneo (Nivel 2) | ~2-5 minutos |
| Archivos personales afectados | 0 (solo se replica a si mismo) |
| Disco 100% limpio | Verificado |

## Creditos

- Analisis y herramienta por [k-sen6](https://github.com/k-sen6)
- Investigacion de ConfuserEx packer basada en trabajo de Jonathan Peters
- Target: Duplicador Windows / ConfuserEx Malware
