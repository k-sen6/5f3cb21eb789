#!/usr/bin/env python3
"""
USB-KILLER v3.0 - Eliminacion ultrarrápida de malware USB
Motor de 3 niveles: patrón → glob → hash
Target: Duplicador Windows / ConfuserEx Malware

Uso:
    python usb_killer.py --scan /media/usb                  # solo detectar
    python usb_killer.py --scan /media/usb --clean           # eliminar
    python usb_killer.py --all --clean --yes                 # todo automatico
    python usb_killer.py --deep --clean                      # escaneo profundo
    python usb_killer.py --vaccine /media/usb                # vacunar
    python usb_killer.py --watch                             # modo monitor
"""

import os, sys, hashlib, json, struct, argparse, logging, shutil
import subprocess, platform, time, re
from datetime import datetime
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, as_completed

# ============================================================
# CONFIGURACION
# ============================================================
SCRIPT_DIR = Path(__file__).parent.resolve()
QUARANTINE_DIR = SCRIPT_DIR / "quarantine"
IS_WINDOWS = platform.system() == "Windows"

KNOWN_VIRUS_SIZE = 373248  # bytes del virus.exe original
KNOWN_HASH = "5f3cb21eb789ea23f470556c733a1dc2e47999daaf33339921db980e4942fa39"
KNOWN_GUIDS = ["87b43f01-0b5e-49b6-8de4-7563e84fd71e"]
KNOWN_STRINGS = ["Windows File Management Optimizer", "Windows Explorer.exe",
                 "ConfuserEx v1.0.0", "ConfusedByAttribute"]
SUSPICIOUS_SIZE_RANGE = (300000, 600000)  # el virus ronda los 373KB
SUSPICIOUS_EXTS = {'.exe', '.scr', '.pif', '.bat', '.vbs', '.ps1', '.dll', '.lnk', '.inf'}
SKIP_DIRS = {'$RECYCLE.BIN', 'System Volume Information', '$Recycle.Bin',
             'System Volume Information', 'recovery', 'Recovery'}
BAD_BAT_NAMES = {'Unhide Files.bat', 'Unhide.bat', 'unhide.bat', 'Unhide Files.bat'}

# ============================================================
# LOGGER (singleton thread-safe)
# ============================================================
class Logger:
    _inst = None
    def __new__(cls, *a, **kw):
        if cls._inst is None:
            cls._inst = super().__new__(cls)
            cls._inst._init = False
        return cls._inst
    def __init__(self, log_file=None):
        if self._init:
            if log_file and log_file != self._lf:
                for h in list(self.log.handlers):
                    if isinstance(h, logging.FileHandler):
                        h.close(); self.log.removeHandler(h)
                fh = logging.FileHandler(log_file, encoding='utf-8')
                fh.setFormatter(self._fmt); self.log.addHandler(fh); self._lf = log_file
            return
        self.log = logging.getLogger('UK')
        self.log.setLevel(logging.INFO); self.log.propagate = False
        self._fmt = logging.Formatter('[%(asctime)s] [%(levelname)s] %(message)s', datefmt='%H:%M:%S')
        self.log.addHandler(logging.StreamHandler())
        if log_file:
            fh = logging.FileHandler(log_file, encoding='utf-8')
            fh.setFormatter(self._fmt); self.log.addHandler(fh)
        self._lf = log_file; self._init = True
    def i(self, m): self.log.info(m)
    def o(self, m): self.log.info(f'[+] {m}')
    def w(self, m): self.log.warning(f'[!] {m}')
    def e(self, m): self.log.error(f'[-] {m}')
    def d(self, m): self.log.warning(f'[!] {m}')
    def x(self, m): self.log.warning(f'[DEL] {m}')

log = Logger()

# ============================================================
# UTILIDADES
# ============================================================
def sha256_of(path):
    try:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
        return h.hexdigest()
    except: return None

def fast_hash(path):
    """Hash rápido: solo primeros y últimos 64KB"""
    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as f:
            head = f.read(65536)
            f.seek(-65536, 2)
            tail = f.read(65536)
        return hashlib.sha256(head + str(size).encode() + tail).hexdigest()[:16]
    except: return None

def search_strings(path, patterns):
    try:
        with open(path, 'rb') as f:
            data = f.read(1048576)  # solo primeros 1MB
        s = data.decode('ascii', errors='replace')
        for p in patterns:
            if p in s:
                return p
        return None
    except: return None

def search_bytes(path, pattern):
    try:
        with open(path, 'rb') as f:
            return pattern in f.read(1048576)
    except: return False

def should_skip_dir(name):
    return name in SKIP_DIRS or name.startswith('.')

# ============================================================
# DETECCION NIVEL 1 - patron por carpeta (ultra rapido)
# ============================================================
def scan_level1(root):
    """Busca patrón [carpeta].exe + Unhide Files.bat en cada subcarpeta"""
    found = []
    try:
        # Primero revisar la propia raíz por Unhide Files.bat sueltos
        for f in os.scandir(root):
            if f.is_file() and f.name in BAD_BAT_NAMES:
                found.append((f.path, 'BAT', f'Unhide: {f.name}'))

        # Luego revisar subcarpetas para patrón [carpeta].exe
        for entry in os.scandir(root):
            if not entry.is_dir() or should_skip_dir(entry.name):
                continue
            dirpath = entry.path
            dirname = entry.name

            # Verificar [carpeta].exe
            exe_path = os.path.join(dirpath, dirname + '.exe')
            if os.path.isfile(exe_path):
                size = os.path.getsize(exe_path)
                if size == KNOWN_VIRUS_SIZE:
                    fhash = sha256_of(exe_path)
                    if fhash == KNOWN_HASH:
                        found.append((exe_path, 'HASH', f'Patrón carpeta: {dirname}.exe'))
                        continue
                if SUSPICIOUS_SIZE_RANGE[0] <= size <= SUSPICIOUS_SIZE_RANGE[1]:
                    found.append((exe_path, 'SIZE', f'Tamaño {size} en carpeta {dirname}'))

            # Verificar Unhide Files.bat dentro de subcarpeta
            bat_path = os.path.join(dirpath, 'Unhide Files.bat')
            if os.path.isfile(bat_path):
                found.append((bat_path, 'BAT', 'Unhide Files.bat'))

            # Verificar .exe con nombre = carpeta (cualquier tamaño)
            if not os.path.isfile(exe_path):
                for f2 in os.scandir(dirpath):
                    if f2.is_file() and f2.name.lower().endswith('.exe'):
                        fsize = os.path.getsize(f2.path)
                        if fsize == KNOWN_VIRUS_SIZE:
                            fhash = sha256_of(f2.path)
                            if fhash == KNOWN_HASH:
                                found.append((f2.path, 'HASH', f'Hash en subdir {dirname}'))
    except PermissionError:
        pass
    return found

# ============================================================
# DETECCION NIVEL 2 - glob por extension (rapido)
# ============================================================
def scan_level2(root):
    """Glob por extensiones ejecutables, filtra por tamaño y hash"""
    found = []
    try:
        for ext in SUSPICIOUS_EXTS:
            pattern = f'**/*{ext}'
            for fp in Path(root).glob(pattern):
                try:
                    if not fp.is_file():
                        continue
                    skip = False
                    for part in fp.parts:
                        if should_skip_dir(part):
                            skip = True; break
                    if skip:
                        continue

                    size = fp.stat().st_size
                    spath = str(fp)

                    # Filtro rápido por tamaño del virus conocido
                    if size == KNOWN_VIRUS_SIZE:
                        fhash = sha256_of(spath)
                        if fhash == KNOWN_HASH:
                            found.append((spath, 'HASH', f'Hash exacto: {fp.name}'))
                            continue

                    # Filtro por rango sospechoso
                    if SUSPICIOUS_SIZE_RANGE[0] <= size <= SUSPICIOUS_SIZE_RANGE[1]:
                        if ext in {'.exe', '.dll', '.scr', '.pif'}:
                            guid = search_bytes(spath, KNOWN_GUIDS[0].encode())
                            if guid:
                                found.append((spath, 'GUID', f'GUID: {fp.name}'))
                                continue
                            s = search_strings(spath, KNOWN_STRINGS)
                            if s:
                                found.append((spath, 'STRING', f'String: {fp.name}'))
                                continue

                    # Unhide Files.bat (cualquier tamaño)
                    if ext == '.bat' and fp.name in BAD_BAT_NAMES:
                        found.append((spath, 'BAT', f'Unhide: {fp.name}'))

                    # .lnk sospechosos
                    if ext == '.lnk':
                        lname = fp.stem.lower()
                        if any(w in lname for w in ['virus', 'explorer', 'svchost', 'usb', 'worm']):
                            found.append((spath, 'LNK', f'LNK: {fp.name}'))
                except (PermissionError, OSError):
                    continue
    except PermissionError:
        pass
    return found

# ============================================================
# DETECCION NIVEL 3 - fuerza bruta (opcional, lento)
# ============================================================
def scan_level3(root):
    """rglob completo con verificación exhaustiva"""
    found = []
    try:
        for fp in Path(root).rglob('*'):
            try:
                if not fp.is_file():
                    continue
                skip = False
                for part in fp.parts:
                    if should_skip_dir(part):
                        skip = True; break
                if skip:
                    continue
                ext = fp.suffix.lower()
                if ext not in SUSPICIOUS_EXTS:
                    continue
                spath = str(fp)
                size = fp.stat().st_size

                if size == KNOWN_VIRUS_SIZE:
                    fhash = sha256_of(spath)
                    if fhash == KNOWN_HASH:
                        found.append((spath, 'HASH', f'Hash exacto: {fp.name}'))
                        continue

                if ext in {'.exe', '.dll', '.scr', '.pif'} and size > 50000:
                    s = search_strings(spath, KNOWN_STRINGS)
                    if s:
                        found.append((spath, 'STRING', f'String: {s}'))

                if ext == '.bat' and fp.name in BAD_BAT_NAMES:
                    found.append((spath, 'BAT', f'Unhide: {fp.name}'))

                if ext == '.inf':
                    try:
                        content = fp.read_text(errors='replace')[:2000]
                        if re.search(r'(?i)open\s*=\s*.+\.(exe|bat|vbs|scr)', content):
                            found.append((spath, 'AUTORUN', 'autorun.inf'))
                    except: pass
            except (PermissionError, OSError):
                continue
    except PermissionError:
        pass
    return found

# ============================================================
# PARALELIZACION
# ============================================================
def scan_worker(args):
    """Worker para multiprocessing"""
    level, root = args
    if level == 1:
        return scan_level1(root)
    elif level == 2:
        return scan_level2(root)
    else:
        return scan_level3(root)

def scan_parallel(root, levels=(1, 2), workers=4):
    """Ejecuta niveles de escaneo en paralelo"""
    all_found = []
    tasks = [(l, root) for l in levels]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(scan_worker, t) for t in tasks]
        for f in as_completed(futures):
            try:
                all_found.extend(f.result(timeout=300))
            except Exception as e:
                log.e(f'Worker error: {e}')
    return all_found

# ============================================================
# ACCIONES
# ============================================================
def delete_file(path, reason='', quarantine=False):
    if not os.path.exists(path):
        return False
    if quarantine:
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        date = datetime.now().strftime('%Y%m%d_%H%M%S')
        hp = (sha256_of(path) or 'nohash')[:12]
        dest = QUARANTINE_DIR / f'{date}_{hp}_{Path(path).name}'
        try:
            shutil.move(path, str(dest))
            (QUARANTINE_DIR / f'{dest.name}.reason').write_text(reason)
            log.o(f'Cuarentena: {Path(path).name}')
            return True
        except: return False
    else:
        try:
            fhash = sha256_of(path)
            os.remove(path)
            log.x(f'{Path(path).name} ({reason})')
            return True
        except PermissionError:
            try:
                if IS_WINDOWS:
                    subprocess.run(['takeown', '/f', path, '/r', '/d', 'y'],
                                   capture_output=True, timeout=10)
                    subprocess.run(['icacls', path, '/grant', f'{os.environ["USERNAME"]}:F'],
                                   capture_output=True, timeout=10)
                os.remove(path)
                log.x(f'{Path(path).name} (con permisos)')
                return True
            except: return False
        except: return False

def kill_processes():
    killed = 0
    for p in ['Windows Explorer', 'virus']:
        try:
            if IS_WINDOWS:
                r = subprocess.run(['taskkill', '/f', '/im', f'{p}.exe'],
                                  capture_output=True, timeout=5)
                if r.returncode == 0: killed += 1
            else:
                r = subprocess.run(['pkill', '-f', p], capture_output=True, timeout=3)
                if r.returncode == 0: killed += 1
        except: pass
    return killed

def clean_registry():
    if not IS_WINDOWS: return 0
    removed = 0
    paths = [
        'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
    ]
    bad = ['Windows Explorer', 'Windows File Management', 'virus', 'svchost']
    for rp in paths:
        try:
            out = subprocess.run(['reg', 'query', rp], capture_output=True,
                                text=True, timeout=10).stdout
            for line in out.split('\n'):
                if any(b in line.lower() for b in bad):
                    parts = line.strip().split()
                    if parts:
                        subprocess.run(['reg', 'delete', rp, '/v', parts[0], '/f'],
                                      capture_output=True, timeout=5)
                        removed += 1
                        log.x(f'Registro: {parts[0]}')
        except: pass
    return removed

def clean_startup():
    if not IS_WINDOWS: return 0
    removed = 0
    startup = os.environ.get('APPDATA', '')
    if startup:
        sd = os.path.join(startup, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup')
        if os.path.isdir(sd):
            for f in os.listdir(sd):
                if any(b in f.lower() for b in ['virus', 'explorer', 'svchost']):
                    try:
                        os.remove(os.path.join(sd, f))
                        log.x(f'Startup: {f}'); removed += 1
                    except: pass
    return removed

def restore_hidden(root):
    restored = 0
    try:
        for entry in os.scandir(root):
            if entry.is_dir() and (entry.name.startswith('.') or
               entry.name in SKIP_DIRS):
                continue
        if IS_WINDOWS:
            r = subprocess.run(
                ['powershell', '-Command',
                 f'Get-ChildItem "{root}" -Force -Directory | Where-Object {{ $_.Attributes -band 2 }} | ForEach-Object {{ $_.Attributes = $_.Attributes -bxor 2 -bxor 4; 1 }} | Measure-Object | Select-Object -ExpandProperty Count'],
                capture_output=True, text=True, timeout=30)
            try: restored = int(r.stdout.strip())
            except: pass
            if restored:
                log.o(f'Restauradas {restored} carpetas ocultas')
    except: pass
    return restored

def create_vaccine(root):
    vp = os.path.join(root, 'autorun.inf')
    mp = os.path.join(root, '.usb_killer_vaccine')
    c = 0
    if not os.path.isdir(vp):
        if os.path.exists(vp):
            try: os.remove(vp)
            except: pass
        try:
            os.makedirs(vp, exist_ok=True)
            if IS_WINDOWS:
                subprocess.run(['attrib', '+R', '+S', '+H', vp], capture_output=True, timeout=5)
            log.o(f'Vacuna creada'); c += 1
        except: pass
    if not os.path.exists(mp):
        try:
            Path(mp).write_text(f'# VACCINATED {datetime.now():%Y-%m-%d}\n')
            if IS_WINDOWS:
                subprocess.run(['attrib', '+H', '+S', mp], capture_output=True, timeout=5)
            c += 1
        except: pass
    return c

# ============================================================
# ESCANEO PRINCIPAL
# ============================================================
def scan_drive(root, auto_clean=False, quarantine=False, fast=True):
    log.i(f'Escaneando: {root}')
    found = []
    deleted = 0

    if not os.path.exists(root):
        log.e(f'No existe: {root}'); return found, deleted

    t0 = time.time()

    if os.path.isfile(root):
        # Archivo individual
        spath = root
        fname = Path(spath).name
        size = os.path.getsize(spath)
        if size == KNOWN_VIRUS_SIZE:
            fhash = sha256_of(spath)
            if fhash == KNOWN_HASH:
                found.append((spath, 'HASH', 'Hash exacto'))
                if auto_clean:
                    delete_file(spath, 'Hash exacto', quarantine); deleted += 1
        elif SUSPICIOUS_SIZE_RANGE[0] <= size <= SUSPICIOUS_SIZE_RANGE[1]:
            if spath.lower().endswith('.exe'):
                s = search_strings(spath, KNOWN_STRINGS)
                if s:
                    found.append((spath, 'STRING', s))
                    if auto_clean:
                        delete_file(spath, f'String: {s}', quarantine); deleted += 1
        return found, deleted

    # NIVEL 1: patrón de carpeta (segundos)
    log.i('Nivel 1: patron por carpeta...')
    t1 = time.time()

    try:
        for entry in os.scandir(root):
            if entry.is_dir() and not should_skip_dir(entry.name):
                f1 = scan_level1(entry.path)
                found.extend(f1)
                for fp, method, detail in f1:
                    log.d(f'{Path(fp).name} ({method}: {detail})')
                    if auto_clean:
                        if delete_file(fp, detail, quarantine): deleted += 1
    except: pass
    log.i(f'Nivel 1: {len([f for f in found if True])} encontrados en {time.time()-t1:.1f}s')

    if fast and found:
        log.i('Patrón detectado en Nivel 1, saltando Nivel 2')
    else:
        # NIVEL 2: glob por extension (minutos)
        log.i('Nivel 2: glob por extension...')
        t2 = time.time()
        f2 = scan_level2(root)
        # Evitar duplicados
        existing = set(fp for fp, _, _ in found)
        for fp, method, detail in f2:
            if fp not in existing:
                found.append((fp, method, detail))
                existing.add(fp)
                log.d(f'{Path(fp).name} ({method}: {detail})')
                if auto_clean:
                    if delete_file(fp, detail, quarantine): deleted += 1
        log.i(f'Nivel 2: {len(f2)} encontrados en {time.time()-t2:.1f}s')

    elapsed = time.time() - t0
    log.i(f'Total: {len(found)} amenazas en {elapsed:.1f}s')
    if not found:
        log.o('Limpio')
    return found, deleted

def watch_mode():
    log.i('Modo monitor: esperando USB...')
    known = set()
    try:
        while True:
            current = set()
            try:
                out = subprocess.run(['lsblk', '-o', 'MOUNTPOINT', '-n', '-l'],
                                   capture_output=True, text=True, timeout=5).stdout
                for line in out.split('\n'):
                    if '/media/' in line or '/mnt/' in line:
                        current.add(line.strip())
            except: pass
            for d in current - known:
                if d:
                    log.i(f'USB: {d}')
                    r, _ = scan_drive(d, auto_clean=True)
                    if r: restore_hidden(d); create_vaccine(d)
            known = current
            time.sleep(2)
    except KeyboardInterrupt:
        log.i('Monitor detenido')

# ============================================================
# GET DRIVES
# ============================================================
def get_drives():
    drives = []
    if IS_WINDOWS:
        try:
            out = subprocess.run(['wmic', 'logicaldisk', 'where', 'drivetype=2',
                                 'get', 'deviceid'], capture_output=True,
                                text=True, timeout=10).stdout
            drives = [f'{l.strip()}\\' for l in out.split('\n')
                     if l.strip() and l.strip() != 'DeviceID']
        except: pass
    else:
        try:
            out = subprocess.run(['lsblk', '-o', 'MOUNTPOINT', '-n', '-l'],
                               capture_output=True, text=True, timeout=10).stdout
            drives = [l.strip() for l in out.split('\n')
                     if '/media/' in l.strip() or '/mnt/' in l.strip()]
        except: pass
    return drives

def get_deep_targets():
    if IS_WINDOWS:
        t = []
        for v in ['APPDATA', 'LOCALAPPDATA', 'TEMP', 'SYSTEMROOT']:
            val = os.environ.get(v)
            if val:
                t.append(val)
                if v == 'SYSTEMROOT':
                    t.append(os.path.join(val, 'Temp'))
                    t.append(os.path.join(val, 'System32'))
        startup = os.environ.get('APPDATA', '')
        if startup:
            t.append(os.path.join(startup, 'Microsoft', 'Windows',
                                  'Start Menu', 'Programs', 'Startup'))
        return [p for p in t if p and os.path.isdir(p)]
    return ['/tmp', os.path.expanduser('~/.local/share')]

# ============================================================
# CLI
# ============================================================
def main():
    p = argparse.ArgumentParser(description='USB-KILLER v3.0')
    p.add_argument('--scan', '-s', help='Ruta a escanear')
    p.add_argument('--all', '-a', action='store_true', help='Todas las unidades')
    p.add_argument('--deep', '-d', action='store_true', help='Escaneo profundo')
    p.add_argument('--clean', '-c', action='store_true', help='Eliminar')
    p.add_argument('--quarantine', '-q', action='store_true', help='Cuarentena')
    p.add_argument('--vaccine', '-v', help='Vacunar ruta')
    p.add_argument('--watch', '-w', action='store_true', help='Modo monitor')
    p.add_argument('--kill', '-k', action='store_true', help='Solo matar procesos')
    p.add_argument('--restore', '-r', action='store_true', help='Restaurar cuarentena')
    p.add_argument('--yes', '-y', action='store_true', help='No preguntar')
    p.add_argument('--fast', '-f', action='store_true', help='Solo Nivel 1')
    p.add_argument('--slow', action='store_true', help='Incluir Nivel 3 (lento)')
    p.add_argument('--log', '-l', help='Archivo de log')
    args = p.parse_args()

    lf = args.log or str(SCRIPT_DIR / f'uk_{datetime.now():%Y%m%d_%H%M%S}.log')
    log.__init__(lf)
    mode = 'ELIMINACION' if args.clean else 'DETECCION'
    log.i(f'USB-KILLER v3.0 | {platform.system()} | Modo: {mode}')

    if args.vaccine:
        create_vaccine(args.vaccine); return
    if args.restore:
        qd = QUARANTINE_DIR
        if qd.exists():
            for f in qd.iterdir():
                if f.suffix != '.reason':
                    print(f'  {f.name}')
            if args.yes or input('Restaurar? (s/N): ').lower() == 's':
                rd = SCRIPT_DIR / 'restored'; rd.mkdir(exist_ok=True)
                for f in qd.iterdir():
                    if f.is_file() and f.suffix != '.reason':
                        shutil.move(str(f), str(rd / f.name))
                log.o(f'Restaurados en {rd}')
        return
    if args.kill:
        k = kill_processes(); log.i(f'Procesos: {k}'); return
    if args.watch:
        watch_mode(); return

    targets = []
    if args.scan:
        if os.path.exists(args.scan): targets.append(args.scan)
        else: log.e(f'No existe: {args.scan}'); return
    elif args.all:
        targets = get_drives()
    else:
        targets = get_drives()
        if not targets:
            log.w('No hay unidades. Usa --scan o --all'); return

    total_found = 0; total_del = 0
    all_found = []

    if args.deep:
        print('\n=== PROFUNDO ===')
        for t in get_deep_targets():
            r, d = scan_drive(t, auto_clean=(args.clean or args.quarantine),
                             quarantine=args.quarantine)
            total_found += len(r); total_del += d; all_found.extend(r)

    for target in targets:
        r, d = scan_drive(target, auto_clean=(args.clean or args.quarantine),
                         quarantine=args.quarantine, fast=not args.slow)
        total_found += len(r); total_del += d; all_found.extend(r)
        if (args.clean or args.quarantine) and r and os.path.isdir(target):
            restore_hidden(target); create_vaccine(target)

    pk = rk = sk = 0
    if args.clean:
        pk = kill_processes()
        if IS_WINDOWS: rk = clean_registry(); sk = clean_startup()

    print(f'\n{"="*50}')
    print(f'  USB-KILLER v3.0 - RESUMEN')
    print(f'{"="*50}')
    print(f'  Amenazas:  {total_found}')
    print(f'  Eliminados: {total_del}')
    print(f'  Procesos:  {pk}')
    print(f'  Registro:  {rk}')
    print(f'  Startup:   {sk}')
    print(f'  Log:       {lf}')
    print(f'{"="*50}\n')
    if all_found:
        for fp, m, d in all_found:
            print(f'  [!] {Path(fp).name} ({m}: {d})')

if __name__ == '__main__':
    main()
