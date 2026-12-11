// Script that decodes and runs a hidden string: eval() over a decoder. Legitimate script rarely
// needs both in one file.
rule script_obfuscation
{
    meta:
        description = "Script that evaluates a decoded string"
        technique = "T1027"

    strings:
        $eval1 = "eval(" nocase
        $eval2 = "Function(" nocase
        $eval3 = "Execute(" nocase
        $decode1 = "unescape(" nocase
        $decode2 = "fromCharCode" nocase
        $decode3 = "atob(" nocase
        $decode4 = "StrReverse(" nocase

    condition:
        filesize < 5MB and any of ($eval*) and any of ($decode*)
}
