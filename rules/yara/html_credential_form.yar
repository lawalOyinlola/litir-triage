// An HTML attachment with a password field: a login page that runs from the reader's disk, where
// no URL filter sees it. Phishing kits send these as "invoice.html" or "voicemail.htm".
rule html_credential_form
{
    meta:
        description = "HTML attachment that asks for a password"
        technique = "T1566.001"

    strings:
        $html1 = "<html" nocase
        $html2 = "<form" nocase
        $html3 = "<!doctype html" nocase
        $password = /<input[^>]{0,200}type\s*=\s*["']?password/ nocase

    condition:
        filesize < 5MB and any of ($html*) and $password
}
