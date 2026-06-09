rule Mal_Win_Duplicador_Explorer {
    meta:
        description = "Detecta la muestra virus.exe (Duplicador Windows / ConfuserEx)"
        author = "USB-KILLER"
        hash = "5f3cb21eb789ea23f470556c733a1dc2e47999daaf33339921db980e4942fa39"
        guid = "87b43f01-0b5e-49b6-8de4-7563e84fd71e"
        severity = "critical"
    strings:
        $guid = "87b43f01-0b5e-49b6-8de4-7563e84fd71e" ascii wide
        $desc = "Windows File Management Optimizer" ascii wide
        $ename = "Windows Explorer.exe" ascii wide
        $conf = "ConfuserEx v1.0.0" ascii wide
        $cba  = "ConfusedByAttribute" ascii wide
        $rsrc = "koi" ascii
        $text_large = { 2E 74 65 78 74 00 00 00 }
    condition:
        uint16(0) == 0x5a4d
        and all of ($guid, $desc, $ename)
        and 1 of ($conf, $cba, $rsrc)
}

rule SUSP_OBF_NET_ConfuserEx_Packer {
    meta:
        description = "Detects binaries packed with ConfuserEx compression/encryption packer"
        author = "USB-KILLER (based on Jonathan Peters research)"
        severity = "high"
    strings:
        $s1 = "GCHandle" ascii
        $s2 = "GCHandleType" ascii
        $op1 = { 5A 20 89 C0 3F 14 6A 5E [8-20] 5A 20 FB 56 4D 44 6A 5E 6D 9E }
        $op2 = { 20 61 FF 6F 00 13 ?? 06 13 ?? 16 13 [10-20] 20 1F 3F 5E 00 5A}
        $op3 = { 16 91 7E [3] 04 17 91 1E 62 60 7E [3] 04 18 91 1F 10 62 60 7E [3] 04 19 91 1F 18 62 }
        $wm = "ConfusedByAttribute" ascii
    condition:
        uint16(0) == 0x5a4d
        and all of ($s1, $s2)
        and 1 of ($op1, $op2, $op3, $wm)
}

rule SUSP_OBF_NET_ConfuserEx_Watermark {
    meta:
        description = "Detects ConfuserEx watermark (ConfusedByAttribute + ConfuserEx string)"
        author = "USB-KILLER"
        severity = "medium"
    strings:
        $w1 = "ConfusedByAttribute" ascii
        $w2 = "ConfuserEx" ascii
        $w3 = "Confuser" ascii
        $net = "mscorlib" ascii
    condition:
        uint16(0) == 0x5a4d
        and $w1
        and 1 of ($w2, $w3)
        and $net
}

rule SUSP_USB_Autorun_Malware {
    meta:
        description = "Detecta posibles malware USB por patrones de autorun.inf y acceso directo"
        author = "USB-KILLER"
        severity = "medium"
    strings:
        $autorun = "autorun.inf" ascii wide nocase
        $open_cmd = "open" ascii wide nocase
        $action = "action" ascii wide nocase
        $shell = "shell" ascii wide nocase
        $lnk_ref = ".lnk" ascii wide nocase
    condition:
        $autorun and $open_cmd and ($action or $shell)
}

rule SUSP_Unhide_Files_Bat {
    meta:
        description = "Detecta Unhide Files.bat - archivo batch malicioso del Duplicador Windows"
        author = "USB-KILLER"
        hash = "e48dec83f6b58af0e24e9a719b52f6b24748f35dc66bf6c4aad75eea6c9b16bc"
        severity = "high"
    strings:
        $name = "Unhide Files.bat" ascii wide nocase
        $attrib = "attrib * -s /d" ascii
        $attrib2 = "attrib * -h /d" ascii
        $attrib3 = "attrib * -h -s /d" ascii
        $exec = "execute_binary{" ascii
        $sg = "set sg=" ascii
        $hidden_msg = "hidden files have been fixed" ascii wide nocase
        $pause = "pause" ascii
    condition:
        $name and $attrib and $exec
        or ($name and $attrib2 and $hidden_msg)
        or (uint32(0) == 0x666f206f and $exec and $attrib)
}
