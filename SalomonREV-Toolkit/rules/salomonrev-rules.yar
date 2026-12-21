/*
 * SPDX-License-Identifier: Apache-2.0
 * SALOMON REV — Pack de règles YARA (techniques & familles génériques)
 * "Salomon REV — en hommage à la NSA et à l'équipe Ghidra"
 * Sous-ensemble compatible moteur intégré (texte/hex + conditions simples)
 * et yara-python officiel.
 */

rule salomon_upx_packed {
    meta:
        desc = "Empaquetage UPX (unpack avant analyse)"
        cwe = "CWE-506"
    strings:
        $s1 = "UPX0"
        $s2 = "UPX1"
        $s3 = "UPX!"
    condition:
        2 of them
}

rule salomon_ransomware_note {
    meta:
        desc = "Rançongiciel : note de rançon / motifs de chiffrement de fichiers"
        cwe = "CWE-327"
    strings:
        $r1 = "your files have been encrypted" nocase
        $r2 = "decrypt your files" nocase
        $r3 = "send bitcoin" nocase
        $r4 = "ransom" nocase
        $r5 = "wallet" nocase
    condition:
        2 of them
}

rule salomon_inject_process {
    meta:
        desc = "Injection de processus (process hollowing / remote thread)"
        cwe = "CWE-94"
    strings:
        $a1 = "VirtualAlloc"
        $a2 = "WriteProcessMemory"
        $a3 = "CreateRemoteThread"
        $a4 = "NtUnmapViewOfSection"
        $a5 = "SetThreadContext"
    condition:
        2 of them
}

rule salomon_anti_debug {
    meta:
        desc = "Anti-débogage / anti-analyse"
        cwe = "CWE-693"
    strings:
        $d1 = "IsDebuggerPresent"
        $d2 = "NtQueryInformationProcess"
        $d3 = "CheckRemoteDebuggerPresent"
        $d4 = "timing_check" nocase
        $d5 = "cpuid"
    condition:
        2 of them
}

rule salomon_cobalt_strike {
    meta:
        desc = "Chaînes typiques Cobalt Strike / beacon config"
    strings:
        $c1 = "beacon.dll"
        $c2 = "cobaltstrike" nocase
        $c3 = "%s (admin)" nocase
        $c4 = "pipe\\msagent_"
        $c5 = "SetSpawnTo"
    condition:
        2 of them
}

rule salomon_keylogger {
    meta:
        desc = "Capture de frappes clavier"
    strings:
        $k1 = "GetAsyncKeyState"
        $k2 = "GetKeyState"
        $k3 = "SetWindowsHookEx"
        $k4 = "keylog" nocase
    condition:
        2 of them
}

rule salomon_net_exfil {
    meta:
        desc = "Exfiltration réseau / téléchargement second stage"
        cwe = "CWE-441"
    strings:
        $n1 = "URLDownloadToFile"
        $n2 = "InternetOpen"
        $n3 = "WinHttpOpen"
        $n4 = "/gate.php"
        $n5 = "panel=" nocase
    condition:
        2 of them
}

rule salomon_suspicious_c2_url {
    meta:
        desc = "URL / IP de commande-et-contrôle embarquée"
    strings:
        $u1 = "http://" ascii
        $u2 = "https://" ascii
        $u3 = "/gate.php"
        $u4 = "/index.php?id="
    condition:
        ($u1 or $u2) and ($u3 or $u4)
}

rule salomon_shellcode_stub {
    meta:
        desc = "Stubs shellcode x86 classiques (nop sled / egg hunter)"
    strings:
        $x1 = { 90 90 90 90 90 90 90 90 90 90 90 90 }
        $x2 = { 66 81 CA FF 0F 42 52 6A 02 }
        $x3 = { FC E8 ?? ?? ?? ?? 60 89 E5 }
    condition:
        any of them
}

rule salomon_elf_suspicious {
    meta:
        desc = "ELF suspect : ptrace anti-debug + écriture mémoire"
    strings:
        $e1 = "/proc/self/mem"
        $e2 = "ptrace"
        $e3 = "LD_PRELOAD" nocase
        $e4 = "/etc/ld.so.preload"
    condition:
        2 of them
}

rule salomon_powershell_enc {
    meta:
        desc = "PowerShell encodé / download cradle"
    strings:
        $p1 = "powershell -enc" nocase
        $p2 = "-EncodedCommand" nocase
        $p3 = "IEX" ascii
        $p4 = "DownloadString" ascii
    condition:
        2 of them
}

rule salomon_eicar_test {
    meta:
        desc = "Chaîne de test EICAR (validation de pipeline)"
    strings:
        $e = "EICAR-TEST-STRING"
    condition:
        $e
}
