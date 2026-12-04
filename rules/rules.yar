/*
  Phishing Intelligence Pipeline - YARA signatures
  version: 1.1
  generated_at: 2026-12-02T12:36:25.261911+00:00
  generator: Phishing Intelligence Pipeline (rules/export.py)
  provenance: docs/reason-codes.yaml -> attachment indicators
*/

rule Office_Macros_MVP
{
    meta:
        description = "Office document with VBA macros"
        author = "Phishing Intelligence Pipeline"
        version = "1.1"
        reason_code = "OFFICE_MACROS"
    strings:
        $zip = { 50 4B 03 04 }
        $vba = "vbaProject.bin" ascii nocase
    condition:
        $zip at 0 and $vba
}

rule Pdf_JavaScript_MVP
{
    meta:
        description = "PDF document with embedded JavaScript"
        author = "Phishing Intelligence Pipeline"
        version = "1.1"
        reason_code = "PDF_JS"
    strings:
        $pdf = "%PDF-"
        $js1 = "/JavaScript" ascii nocase
        $js2 = "/JS" ascii nocase
    condition:
        $pdf at 0 and any of ($js*)
}

rule Archive_Path_Traversal_MVP
{
    meta:
        description = "Archive entries attempting path traversal"
        author = "Phishing Intelligence Pipeline"
        version = "1.1"
        reason_code = "ARCHIVE_PATH_TRAVERSAL"
    strings:
        $zip = { 50 4B 03 04 }
        $trav = "../" ascii
        $trav2 = "..\\" ascii
    condition:
        $zip at 0 and 2 of them
}

rule Obfuscated_JavaScript_MVP
{
    meta:
        description = "JavaScript using eval/atob-style obfuscation"
        author = "Phishing Intelligence Pipeline"
        version = "1.1"
        reason_code = "SUSPICIOUS_JS"
    strings:
        $eval = "eval(" ascii
        $atob = "atob(" ascii
        $fromcharcode = "fromCharCode" ascii
    condition:
        $eval and 1 of ($atob, $fromchar*)
}
