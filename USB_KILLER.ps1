<#
.SYNOPSIS
    USB-KILLER v3.0 - Eliminacion ultrarrápida de malware USB
    Target: Duplicador Windows / ConfuserEx Malware
.DESCRIPTION
    Escaneo de 3 niveles: patrón → glob → hash
    Busca, elimina y vacuna unidades USB contra malware.
.PARAMETER Scan
    Ruta a escanear
.PARAMETER All
    Todas las unidades removibles
.PARAMETER Clean
    Eliminar amenazas automaticamente
.PARAMETER Quarantine
    Enviar a cuarentena en lugar de eliminar
.PARAMETER Vaccine
    Solo vacunar la ruta especificada
.PARAMETER Watch
    Modo monitor (esperar USB)
.PARAMETER Fast
    Solo Nivel 1 (mas rapido)
.PARAMETER Deep
    Escaneo profundo (incluye sistema)
.PARAMETER Yes
    No preguntar confirmacion
.PARAMETER Restore
    Restaurar cuarentena
.PARAMETER Log
    Archivo de log
.PARAMETER Kill
    Solo matar procesos
.EXAMPLE
    .\USB_KILLER.ps1 -All -Clean -Yes
    .\USB_KILLER.ps1 -Scan D:\ -Clean -Yes
#>

param(
    [string]$Scan = "",
    [switch]$All,
    [switch]$Clean,
    [switch]$Quarantine,
    [string]$Vaccine = "",
    [switch]$Watch,
    [switch]$Fast,
    [switch]$Slow,
    [switch]$Deep,
    [switch]$Yes,
    [switch]$Restore,
    [string]$Log = "",
    [switch]$Kill
)

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$QuarantineDir = Join-Path $ScriptDir "quarantine"
$KNOWN_HASH = "5f3cb21eb789ea23f470556c733a1dc2e47999daaf33339921db980e4942fa39"
$KNOWN_VIRUS_SIZE = 373248
$KNOWN_GUIDS = @("87b43f01-0b5e-49b6-8de4-7563e84fd71e")
$KNOWN_STRINGS = @("Windows File Management Optimizer", "Windows Explorer.exe", "ConfuserEx v1.0.0")
$SUSPICIOUS_SIZE_MIN = 300000
$SUSPICIOUS_SIZE_MAX = 600000
$SKIP_DIRS = @('$RECYCLE.BIN', 'System Volume Information', '$Recycle.Bin', 'Recovery')
$BAD_BAT = @('Unhide Files.bat', 'Unhide.bat', 'unhide.bat')

if ($Log -eq "") {
    $Log = Join-Path $ScriptDir ("uk_{0:yyyyMMdd_HHmmss}.log" -f (Get-Date))
}

# LOG
function Write-Log {
    param([string]$Level, [string]$Msg)
    $ts = Get-Date -Format "HH:mm:ss"
    $line = "[$ts] [$Level] $Msg"
    if ($Level -eq "INFO") { Write-Host $line }
    elseif ($Level -eq "OK") { Write-Host $line -ForegroundColor Green }
    elseif ($Level -eq "WARN") { Write-Host $line -ForegroundColor Yellow }
    elseif ($Level -eq "ERR") { Write-Host $line -ForegroundColor Red }
    elseif ($Level -eq "DEL") { Write-Host $line -ForegroundColor Red }
    elseif ($Level -eq "DET") { Write-Host $line -ForegroundColor Yellow }
    Add-Content -Path $Log -Value $line
}

# HASH
function Get-SHA256 {
    param([string]$Path)
    try {
        return (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLower()
    } catch { return $null }
}

# HELPER: skip dirs
function Should-Skip {
    param([string]$Name)
    if ($SKIP_DIRS -contains $Name) { return $true }
    if ($Name.StartsWith('.')) { return $true }
    return $false
}

# NIVEL 1: patron por carpeta
function Scan-Level1 {
    param([string]$Root)
    $found = @()
    try {
        # Primero revisar la propia raiz por Unhide Files.bat sueltos
        $files = Get-ChildItem -Path $Root -File -Force -ErrorAction SilentlyContinue | Where-Object { $BAD_BAT -contains $_.Name }
        foreach ($f in $files) {
            $found += @{ Path = $f.FullName; Method = 'BAT'; Detail = "Unhide: $($f.Name)" }
        }
        # Luego revisar subcarpetas para patron [carpeta].exe
        $dirs = Get-ChildItem -Path $Root -Directory -Force -ErrorAction SilentlyContinue
        foreach ($d in $dirs) {
            if (Should-Skip $d.Name) { continue }
            $exePath = Join-Path $d.FullName ($d.Name + '.exe')
            if (Test-Path $exePath) {
                $size = (Get-Item $exePath).Length
                if ($size -eq $KNOWN_VIRUS_SIZE) {
                    $h = Get-SHA256 $exePath
                    if ($h -eq $KNOWN_HASH) {
                        $found += @{ Path = $exePath; Method = 'HASH'; Detail = "Patron carpeta: $($d.Name).exe" }
                        continue
                    }
                }
                if ($size -ge $SUSPICIOUS_SIZE_MIN -and $size -le $SUSPICIOUS_SIZE_MAX) {
                    $found += @{ Path = $exePath; Method = 'SIZE'; Detail = "Tamaño $size en $($d.Name)" }
                }
            }
            $batPath = Join-Path $d.FullName "Unhide Files.bat"
            if (Test-Path $batPath) {
                $found += @{ Path = $batPath; Method = 'BAT'; Detail = "Unhide Files.bat" }
            }
        }
    } catch {}
    return $found
}

# NIVEL 2: glob por extension
function Scan-Level2 {
    param([string]$Root)
    $found = @()
    $exts = @('.exe', '.scr', '.pif', '.bat', '.vbs', '.ps1', '.dll', '.lnk', '.inf')
    try {
        $files = Get-ChildItem -Path $Root -Recurse -Force -ErrorAction SilentlyContinue -File | Where-Object {
            $exts -contains $_.Extension.ToLower()
        }
        foreach ($f in $files) {
            $skip = $false
            foreach ($part in $f.FullName.Split([IO.Path]::DirectorySeparatorChar)) {
                if (Should-Skip $part) { $skip = $true; break }
            }
            if ($skip) { continue }

            $size = $f.Length
            $spath = $f.FullName
            $name = $f.Name

            if ($size -eq $KNOWN_VIRUS_SIZE -and $f.Extension.ToLower() -eq '.exe') {
                $h = Get-SHA256 $spath
                if ($h -eq $KNOWN_HASH) {
                    $found += @{ Path = $spath; Method = 'HASH'; Detail = "Hash exacto: $name" }
                    continue
                }
            }

            if ($size -ge $SUSPICIOUS_SIZE_MIN -and $size -le $SUSPICIOUS_SIZE_MAX -and @('.exe','.dll','.scr','.pif') -contains $f.Extension.ToLower()) {
                try {
                    $stream = [System.IO.File]::OpenRead($spath)
                    $buffer = New-Object byte[] (1MB)
                    $read = $stream.Read($buffer, 0, $buffer.Length)
                    $stream.Close()
                    $content = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $read)
                    foreach ($s in $KNOWN_STRINGS) {
                        if ($content.Contains($s)) {
                            $found += @{ Path = $spath; Method = 'STRING'; Detail = "$s en $name" }
                            break
                        }
                    }
                    foreach ($g in $KNOWN_GUIDS) {
                        if ($content.Contains($g)) {
                            $found += @{ Path = $spath; Method = 'GUID'; Detail = "GUID en $name" }
                            break
                        }
                    }
                } catch {}
            }

            if ($f.Extension.ToLower() -eq '.bat' -and $BAD_BAT -contains $name) {
                $found += @{ Path = $spath; Method = 'BAT'; Detail = "Unhide: $name" }
            }

            if ($f.Extension.ToLower() -eq '.inf') {
                try {
                    $txt = Get-Content -Path $spath -TotalCount 100 -Raw -ErrorAction SilentlyContinue
                    if ($txt -match '(?i)open\s*=\s*.+\.(exe|bat|vbs|scr)') {
                        $found += @{ Path = $spath; Method = 'AUTORUN'; Detail = "autorun.inf: $name" }
                    }
                } catch {}
            }
        }
    } catch {}
    return $found
}

# ELIMINAR
function Remove-Threat {
    param([string]$Path, [string]$Reason, [bool]$MoveQuarantine = $false)
    if (-not (Test-Path $Path)) { return $false }
    if ($MoveQuarantine) {
        if (-not (Test-Path $QuarantineDir)) { New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null }
        $date = Get-Date -Format "yyyyMMdd_HHmmss"
        $hp = (Get-SHA256 $Path).Substring(0,12)
        $dest = Join-Path $QuarantineDir ("{0}_{1}_{2}" -f $date, $hp, (Split-Path $Path -Leaf))
        try {
            Move-Item -Path $Path -Destination $dest -Force -ErrorAction Stop
            Set-Content -Path ($dest + ".reason") -Value $Reason
            Write-Log -Level OK -Msg "Cuarentena: $(Split-Path $Path -Leaf)"
            return $true
        } catch { return $false }
    } else {
        try {
            Remove-Item -Path $Path -Force -ErrorAction Stop
            Write-Log -Level DEL -Msg "$(Split-Path $Path -Leaf) ($Reason)"
            return $true
        } catch {
            try {
                takeown /f $Path /r /d y | Out-Null
                icacls $Path /grant "${env:USERNAME}:F" | Out-Null
                Remove-Item -Path $Path -Force -ErrorAction Stop
                Write-Log -Level DEL -Msg "$(Split-Path $Path -Leaf) ($Reason)"
                return $true
            } catch { return $false }
        }
    }
}

# MATAR PROCESOS
function Kill-VirusProcesses {
    $killed = 0
    $procs = @('Windows Explorer', 'virus')
    foreach ($p in $procs) {
        try {
            Get-Process -Name $p -ErrorAction SilentlyContinue | Stop-Process -Force
            $killed++
        } catch {}
    }
    return $killed
}

# RESTAURAR OCULTOS
function Restore-HiddenFolders {
    param([string]$Root)
    $count = 0
    try {
        $folders = Get-ChildItem -Path $Root -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Attributes -band [System.IO.FileAttributes]::Hidden }
        foreach ($f in $folders) {
            if (Should-Skip $f.Name) { continue }
            $f.Attributes = $f.Attributes -bxor [System.IO.FileAttributes]::Hidden -bxor [System.IO.FileAttributes]::System
            $count++
        }
        if ($count -gt 0) { Write-Log -Level OK -Msg "Restauradas $count carpetas ocultas" }
    } catch {}
    return $count
}

# VACUNA
function Create-Vaccine {
    param([string]$Root)
    $vp = Join-Path $Root "autorun.inf"
    $mp = Join-Path $Root ".usb_killer_vaccine"
    $c = 0
    if (-not (Test-Path $vp -PathType Container)) {
        if (Test-Path $vp) { Remove-Item $vp -Force -ErrorAction SilentlyContinue }
        try {
            New-Item -ItemType Directory -Path $vp -Force | Out-Null
            attrib +R +S +H $vp | Out-Null
            Write-Log -Level OK -Msg "Vacuna creada"
            $c++
        } catch {}
    }
    if (-not (Test-Path $mp)) {
        try {
            "# VACCINATED $(Get-Date -Format 'yyyy-MM-dd')" | Set-Content -Path $mp
            attrib +H +S $mp | Out-Null
            $c++
        } catch {}
    }
    return $c
}

# ESCANEAR DISCO
function Scan-Drive {
    param([string]$Root, [bool]$AutoClean = $false, [bool]$MoveQuarantine = $false, [bool]$FastMode = (-not $Fast))
    $found = @(); $deleted = 0
    Write-Log -Level INFO -Msg "Escaneando: $Root"
    $t0 = Get-Date

    # Nivel 1 - raiz
    Write-Log -Level INFO -Msg "Nivel 1: patron por carpeta..."
    $rootName = Split-Path $Root -Leaf
    $rootExe = Join-Path $Root ($rootName + '.exe')
    if (Test-Path $rootExe) {
        $size = (Get-Item $rootExe).Length
        if ($size -eq $KNOWN_VIRUS_SIZE) {
            $h = Get-SHA256 $rootExe
            if ($h -eq $KNOWN_HASH) {
                $found += @{ Path = $rootExe; Method = 'HASH'; Detail = "Patron raiz: $rootName.exe" }
                Write-Log -Level DET -Msg "$($rootName).exe (HASH: patron raiz)"
                if ($AutoClean) { if (Remove-Threat -Path $rootExe -Reason "Patron raiz" -MoveQuarantine $MoveQuarantine) { $deleted++ } }
            }
        }
    }
    $rootBat = Join-Path $Root 'Unhide Files.bat'
    if (Test-Path $rootBat) {
        $found += @{ Path = $rootBat; Method = 'BAT'; Detail = 'Unhide Files.bat en raiz' }
        Write-Log -Level DET -Msg "Unhide Files.bat (raiz)"
        if ($AutoClean) { if (Remove-Threat -Path $rootBat -Reason "Unhide Files.bat en raiz" -MoveQuarantine $MoveQuarantine) { $deleted++ } }
    }

    $f1 = Scan-Level1 $Root
    foreach ($f in $f1) {
        $found += $f
        Write-Log -Level DET -Msg "$((Split-Path $f.Path -Leaf)) ($($f.Method): $($f.Detail))"
        if ($AutoClean) {
            if (Remove-Threat -Path $f.Path -Reason $f.Detail -MoveQuarantine $MoveQuarantine) { $deleted++ }
        }
    }

    if ($FastMode -and $found.Count -gt 0) {
        Write-Log -Level INFO -Msg "Patrón detectado en Nivel 1, saltando Nivel 2"
    } else {
        Write-Log -Level INFO -Msg "Nivel 2: glob por extension..."
        $f2 = Scan-Level2 $Root
        $existing = @{}
        foreach ($f in $found) { $existing[$f.Path] = $true }
        foreach ($f in $f2) {
            if (-not $existing.ContainsKey($f.Path)) {
                $found += $f
                Write-Log -Level DET -Msg "$((Split-Path $f.Path -Leaf)) ($($f.Method): $($f.Detail))"
                if ($AutoClean) {
                    if (Remove-Threat -Path $f.Path -Reason $f.Detail -MoveQuarantine $MoveQuarantine) { $deleted++ }
                }
            }
        }
    }

    $elapsed = ((Get-Date) - $t0).TotalSeconds
    Write-Log -Level INFO -Msg "Total: $($found.Count) amenazas en $([math]::Round($elapsed,1))s"
    if ($found.Count -eq 0) { Write-Log -Level OK -Msg "Limpio" }

    return $found, $deleted
}

# OBTENER UNIDADES
function Get-RemovableDrives {
    $drives = Get-WmiObject Win32_LogicalDisk | Where-Object { $_.DriveType -eq 2 }
    return $drives | ForEach-Object { $_.DeviceID + '\' }
}

function Get-DeepTargets {
    $targets = @()
    if ($env:APPDATA) { $targets += $env:APPDATA }
    if ($env:LOCALAPPDATA) { $targets += $env:LOCALAPPDATA }
    if ($env:TEMP) { $targets += $env:TEMP }
    if ($env:SYSTEMROOT) {
        $targets += Join-Path $env:SYSTEMROOT "Temp"
        $targets += Join-Path $env:SYSTEMROOT "System32"
    }
    if ($env:APPDATA) {
        $startup = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"
        if (Test-Path $startup) { $targets += $startup }
    }
    return $targets | Where-Object { Test-Path $_ }
}

# WATCH MODE
function Watch-Mode {
    Write-Log -Level INFO -Msg "Modo monitor: esperando USB..."
    $known = @{}
    while ($true) {
        $current = @{}
        try {
            $drives = Get-RemovableDrives
            foreach ($d in $drives) { $current[$d] = $true }
        } catch {}
        foreach ($d in $current.Keys) {
            if (-not $known.ContainsKey($d)) {
                Start-Sleep -Seconds 3
                Write-Log -Level INFO -Msg "USB detectado: $d"
                $r, $_ = Scan-Drive -Root $d -AutoClean $true
                if ($r.Count -gt 0) {
                    Restore-HiddenFolders $d
                    Create-Vaccine $d
                }
            }
        }
        $known = $current
        Start-Sleep -Seconds 2
    }
}

# MAIN
Write-Log -Level INFO -Msg "USB-KILLER v3.0 | Windows | Modo: $('ELIMINACION' -f $Clean) "

if ($Vaccine -ne "") {
    Create-Vaccine $Vaccine
    return
}

if ($Restore) {
    if (Test-Path $QuarantineDir) {
        $items = Get-ChildItem $QuarantineDir | Where-Object { $_.Extension -ne '.reason' }
        foreach ($i in $items) { Write-Host "  $($i.Name)" }
        if ($Yes -or (Read-Host "Restaurar? (s/N)").ToLower() -eq 's') {
            $rd = Join-Path $ScriptDir "restored"
            New-Item -ItemType Directory -Path $rd -Force | Out-Null
            foreach ($i in $items) {
                Move-Item -Path $i.FullName -Destination (Join-Path $rd $i.Name) -Force
            }
            Write-Log -Level OK -Msg "Restaurados en $rd"
        }
    }
    return
}

if ($Kill) {
    $k = Kill-VirusProcesses
    Write-Log -Level INFO -Msg "Procesos terminados: $k"
    return
}

if ($Watch) {
    Watch-Mode
    return
}

$targets = @()
if ($Scan -ne "") {
    if (Test-Path $Scan) { $targets += $Scan }
    else { Write-Log -Level ERR -Msg "No existe: $Scan"; return }
} elseif ($All) {
    $targets = Get-RemovableDrives
} else {
    $targets = Get-RemovableDrives
    if ($targets.Count -eq 0) { Write-Log -Level WARN -Msg "No hay unidades. Usa -Scan o -All"; return }
}

$useFastMode = ($Fast -or (-not $Slow))
$totalFound = 0; $totalDel = 0; $allFound = @()

if ($Deep) {
    Write-Host "`n=== PROFUNDO ==="
    foreach ($t in Get-DeepTargets) {
        $r, $d = Scan-Drive -Root $t -AutoClean ($Clean -or $Quarantine) -MoveQuarantine $Quarantine -FastMode $useFastMode
        $totalFound += $r.Count; $totalDel += $d; $allFound += $r
    }
}

foreach ($target in $targets) {
    $r, $d = Scan-Drive -Root $target -AutoClean ($Clean -or $Quarantine) -MoveQuarantine $Quarantine -FastMode $useFastMode
    $totalFound += $r.Count; $totalDel += $d; $allFound += $r
    if (($Clean -or $Quarantine) -and $r.Count -gt 0) {
        Restore-HiddenFolders $target
        Create-Vaccine $target
    }
}

$pk = 0; $rk = 0; $sk = 0
if ($Clean) {
    $pk = Kill-VirusProcesses
}

Write-Host "`n============================================="
Write-Host "  USB-KILLER v3.0 - RESUMEN"
Write-Host "============================================="
Write-Host "  Amenazas:   $totalFound"
Write-Host "  Eliminados: $totalDel"
Write-Host "  Procesos:   $pk"
Write-Host "  Log:        $Log"
Write-Host "============================================="
if ($allFound.Count -gt 0) {
    foreach ($f in $allFound) {
        Write-Host "  [!] $(Split-Path $f.Path -Leaf) ($($f.Method): $($f.Detail))"
    }
}
