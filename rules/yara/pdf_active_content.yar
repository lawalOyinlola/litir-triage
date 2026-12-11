// A PDF that runs script, launches a program or carries a file when it is opened. A plain
// document needs none of these.
rule pdf_active_content
{
    meta:
        description = "PDF with JavaScript, a launch action or an embedded file"
        technique = "T1566.001"

    strings:
        $js1 = "/JavaScript"
        $js2 = /\/JS[\s\/(<\[]/
        $launch = "/Launch"
        $embedded = "/EmbeddedFile"

    condition:
        uint32(0) == 0x46445025 and any of ($js*, $launch, $embedded)
}
