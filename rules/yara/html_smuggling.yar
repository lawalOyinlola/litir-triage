// HTML smuggling (ATT&CK T1027.006): script in an HTML attachment builds a file in the browser
// and saves it, so the payload never crosses the mail gateway as a file.
rule html_smuggling
{
    meta:
        description = "HTML attachment that builds a file in script and downloads it"
        technique = "T1027.006"

    strings:
        $script = "<script" nocase
        $blob = "new Blob(" nocase
        $decode1 = "atob(" nocase
        $decode2 = "Uint8Array" nocase
        $save1 = ".download" nocase
        $save2 = "msSaveOrOpenBlob" nocase
        $save3 = "createObjectURL" nocase

    condition:
        filesize < 10MB and $script and $blob and any of ($decode*) and any of ($save*)
}
