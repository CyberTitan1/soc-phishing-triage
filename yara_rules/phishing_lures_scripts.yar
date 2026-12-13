rule Phishing_HTML_External_Credential_Submission : phishing html credential
{
    meta:
        description = "External web form combines credential collection with a phishing lure"
        confidence = "high"
    strings:
        $form = /<form[^>]*action[ \t]*=[ \t]*["']https?:\/\// nocase ascii
        $password = /<input[^>]*type[ \t]*=[ \t]*["']password/ nocase ascii
        $post = /<form[^>]*method[ \t]*=[ \t]*["']post/ nocase ascii
        $lure_verify = "verify your account" ascii wide nocase
        $lure_document = "view the secure document" ascii wide nocase
        $lure_payment = "review your payment" ascii wide nocase
    condition:
        $form and $password and ($post or 1 of ($lure_verify, $lure_document, $lure_payment))
}

rule PowerShell_Download_And_Execute_Chain : phishing script lolbin
{
    meta:
        description = "PowerShell combines remote retrieval, execution, and an evasion option"
        confidence = "medium"
    strings:
        $ps = "powershell" ascii wide nocase
        $download_1 = "DownloadString" ascii wide nocase
        $download_2 = "Invoke-WebRequest" ascii wide nocase
        $download_3 = "Net.WebClient" ascii wide nocase
        $execute_1 = "Invoke-Expression" ascii wide nocase
        $execute_2 = "IEX" ascii wide nocase
        $evasion_1 = "-EncodedCommand" ascii wide nocase
        $evasion_2 = "-WindowStyle Hidden" ascii wide nocase
        $evasion_3 = "-ExecutionPolicy Bypass" ascii wide nocase
    condition:
        $ps and 1 of ($download_*) and 1 of ($execute_*) and 1 of ($evasion_*)
}

rule Script_Host_Remote_Content_Execution : phishing script lolbin
{
    meta:
        description = "Windows script host or HTML application launches remotely retrieved content"
        confidence = "medium"
    strings:
        $host_1 = "wscript.exe" ascii wide nocase
        $host_2 = "cscript.exe" ascii wide nocase
        $host_3 = "mshta.exe" ascii wide nocase
        $network_1 = "MSXML2.XMLHTTP" ascii wide nocase
        $network_2 = "WinHttp.WinHttpRequest" ascii wide nocase
        $save = "ADODB.Stream" ascii wide nocase
        $execute_1 = "Shell.Run" ascii wide nocase
        $execute_2 = "CreateObject(\"WScript.Shell\")" ascii wide nocase
        $remote = "https://" ascii wide nocase
    condition:
        1 of ($host_*) and 1 of ($network_*) and $remote
        and 1 of ($save, $execute_1, $execute_2)
}

rule Regsvr32_Remote_Scriptlet_Execution : phishing script lolbin
{
    meta:
        description = "Regsvr32 scriptlet execution includes a remote scrobj reference"
        confidence = "high"
    strings:
        $regsvr = "regsvr32" ascii wide nocase
        $scrobj = "scrobj.dll" ascii wide nocase
        $silent = "/s" ascii wide nocase
        $install = "/i:" ascii wide nocase
        $url_1 = "http://" ascii wide nocase
        $url_2 = "https://" ascii wide nocase
    condition:
        $regsvr and $scrobj and 1 of ($install, $silent) and 1 of ($url_*)
}
