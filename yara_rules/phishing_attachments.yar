rule Suspicious_Windows_Script_Execution : windows script lolbin
{
    meta:
        description = "Script content combines PowerShell execution options with retrieval or execution indicators"
        confidence = "medium"
    strings:
        $powershell = "powershell" ascii wide nocase
        $encoded = "-encodedcommand" ascii wide nocase
        $enc_flag = "-enc " ascii wide nocase
        $bypass = "-executionpolicy bypass" ascii wide nocase
        $hidden = "-windowstyle hidden" ascii wide nocase
        $downloadstring = "downloadstring" ascii wide nocase
        $webrequest = "invoke-webrequest" ascii wide nocase
        $webclient = "net.webclient" ascii wide nocase
        $iex = "invoke-expression" ascii wide nocase
        $wscript = "wscript.shell" ascii wide nocase
        $adodb = "adodb.stream" ascii wide nocase
    condition:
        ($powershell and 2 of ($encoded, $enc_flag, $bypass, $hidden,
                               $downloadstring, $webrequest, $webclient, $iex))
        or
        ($wscript and $adodb and 1 of ($downloadstring, $webrequest, $webclient))
}

rule Suspicious_PDF_Active_Content : pdf active_content
{
    meta:
        description = "PDF contains launch or JavaScript actions in an active-document context"
        confidence = "medium"
    strings:
        $pdf = "%PDF-" ascii
        $javascript = "/JavaScript" ascii
        $open_action = "/OpenAction" ascii
        $launch = "/Launch" ascii
        $additional_action = "/AA" ascii
    condition:
        $pdf and (($launch and 1 of ($javascript, $open_action, $additional_action))
                  or 2 of ($javascript, $open_action, $additional_action))
}

rule PE_With_Suspicious_Strings : pe loader
{
    meta:
        description = "PE contains multiple process or download-related API indicators"
        confidence = "medium"
    strings:
        $mz = { 4D 5A }
        $download = "URLDownloadToFile" ascii wide nocase
        $write_memory = "WriteProcessMemory" ascii wide nocase
        $remote_thread = "CreateRemoteThread" ascii wide nocase
        $allocate = "VirtualAlloc" ascii wide nocase
        $execute = "WinExec" ascii wide nocase
    condition:
        $mz at 0 and 2 of ($download, $write_memory, $remote_thread, $allocate, $execute)
}

rule Phishing_HTML_External_Credential_Form : phishing html credential
{
    meta:
        description = "HTML submits credentials to an external form endpoint"
        confidence = "high"
    strings:
        $form_action = /<form[^>]*action[ \t]*=[ \t]*["']https?:\/\// nocase ascii
        $password_field = /<input[^>]*type[ \t]*=[ \t]*["']password/ nocase ascii
        $post_method = /<form[^>]*method[ \t]*=[ \t]*["']post/ nocase ascii
        $credential_lure = "verify your account" ascii wide nocase
    condition:
        $form_action and $password_field and ($post_method or $credential_lure)
}

rule Phishing_HTML_Hidden_External_Frame : phishing html
{
    meta:
        description = "HTML hides an externally hosted frame alongside credential-related content"
        confidence = "medium"
    strings:
        $iframe = "<iframe" ascii nocase
        $hidden = "display:none" ascii nocase
        $hidden_alt = "visibility:hidden" ascii nocase
        $remote_source = "src=\"http" ascii nocase
        $remote_source_alt = "src='http" ascii nocase
        $credential = "password" ascii nocase
    condition:
        $iframe and 1 of ($hidden, $hidden_alt)
        and 1 of ($remote_source, $remote_source_alt)
        and $credential
}

rule Office_External_Macro_Template : office external macro
{
    meta:
        description = "Office content references an external template or macro-capable document"
        confidence = "medium"
    strings:
        $external_mode = "TargetMode=\"External\"" ascii nocase
        $target_http = "Target=\"https://" ascii nocase
        $target_http_single = "Target='https://" ascii nocase
        $dotm = ".dotm" ascii wide nocase
        $docm = ".docm" ascii wide nocase
        $xlam = ".xlam" ascii wide nocase
    condition:
        $external_mode and 1 of ($target_http, $target_http_single)
        and 1 of ($dotm, $docm, $xlam)
}

rule Office_Macro_AutoExec_And_Command : office macro execution
{
    meta:
        description = "Office auto-execution names occur with command or script-launch indicators"
        confidence = "medium"
    strings:
        $auto_open = "AutoOpen" ascii wide nocase
        $document_open = "Document_Open" ascii wide nocase
        $workbook_open = "Workbook_Open" ascii wide nocase
        $wscript = "WScript.Shell" ascii wide nocase
        $powershell = "powershell.exe" ascii wide nocase
        $create_object = "CreateObject(" ascii wide nocase
        $download = "URLDownloadToFile" ascii wide nocase
        $shell_run = "Shell.Run" ascii wide nocase
    condition:
        1 of ($auto_open, $document_open, $workbook_open)
        and 2 of ($wscript, $powershell, $create_object, $download, $shell_run)
}

rule ODF_External_Script_Link : odf external script
{
    meta:
        description = "ODF content links to external resources and script-capable content"
        confidence = "medium"
    strings:
        $xlink = "xlink:href" ascii nocase
        $http = "http://" ascii nocase
        $https = "https://" ascii nocase
        $script_uri = "vnd.sun.star.script:" ascii nocase
        $basic_library = "BasicLibraries" ascii wide nocase
        $javascript = "javascript:" ascii nocase
    condition:
        $xlink and 1 of ($http, $https)
        and 1 of ($script_uri, $basic_library, $javascript)
}

rule Windows_Script_Host_Network_Dropper : windows script network
{
    meta:
        description = "Windows script host retrieves remote content and writes or launches a file"
        confidence = "medium"
    strings:
        $wscript = "WScript.Shell" ascii wide nocase
        $xmlhttp = "MSXML2.XMLHTTP" ascii wide nocase
        $server_xmlhttp = "ServerXMLHTTP" ascii wide nocase
        $adodb = "ADODB.Stream" ascii wide nocase
        $save_file = "SaveToFile" ascii wide nocase
        $run = "Shell.Run" ascii wide nocase
    condition:
        $wscript and 1 of ($xmlhttp, $server_xmlhttp)
        and 2 of ($adodb, $save_file, $run)
}

rule PowerShell_Encoded_Downloader : powershell downloader
{
    meta:
        description = "PowerShell combines an evasion option with remote content retrieval"
        confidence = "medium"
    strings:
        $powershell = "powershell" ascii wide nocase
        $encoded = "-EncodedCommand" ascii wide nocase
        $bypass = "-ExecutionPolicy Bypass" ascii wide nocase
        $hidden = "-WindowStyle Hidden" ascii wide nocase
        $download_string = "DownloadString" ascii wide nocase
        $invoke_web = "Invoke-WebRequest" ascii wide nocase
        $net_webclient = "Net.WebClient" ascii wide nocase
    condition:
        $powershell and 1 of ($encoded, $bypass, $hidden)
        and 1 of ($download_string, $invoke_web, $net_webclient)
}

rule Office_External_Relationship_To_Script : office external script
{
    meta:
        description = "Office relationship points externally to a script-like resource"
        confidence = "medium"
    strings:
        $external_mode = "TargetMode=\"External\"" ascii nocase
        $target_http = "Target=\"https://" ascii nocase
        $target_http_single = "Target='https://" ascii nocase
        $script_target = ".ps1" ascii wide nocase
        $vbs_target = ".vbs" ascii wide nocase
        $hta_target = ".hta" ascii wide nocase
        $js_target = ".js" ascii wide nocase
    condition:
        $external_mode and 1 of ($target_http, $target_http_single)
        and 1 of ($script_target, $vbs_target, $hta_target, $js_target)
}

rule Ransomware_Crypto_And_Ransom_Note : ransomware encryption
{
    meta:
        description = "Cryptographic APIs occur with ransom instructions or payment language"
        confidence = "high"
    strings:
        $crypto_api = "CryptEncrypt" ascii wide nocase
        $bcrypt_api = "BCryptEncrypt" ascii wide nocase
        $crypto_provider = "CryptAcquireContext" ascii wide nocase
        $aes_managed = "AesManaged" ascii wide nocase
        $encrypted_files = "files have been encrypted" ascii wide nocase
        $decrypt_files = "decrypt your files" ascii wide nocase
        $restore_files = "restore your files" ascii wide nocase
        $bitcoin = "bitcoin" ascii wide nocase
        $ransom_payment = "payment to decrypt" ascii wide nocase
    condition:
        1 of ($crypto_api, $bcrypt_api, $crypto_provider, $aes_managed)
        and 2 of ($encrypted_files, $decrypt_files, $restore_files, $bitcoin, $ransom_payment)
}

rule Ransomware_Recovery_Disruption : ransomware shadow_copy
{
    meta:
        description = "Recovery or shadow-copy disruption combines with encryption or ransom evidence"
        confidence = "high"
    strings:
        $vssadmin = "vssadmin delete shadows" ascii wide nocase
        $wmic_shadow = "wmic shadowcopy delete" ascii wide nocase
        $wbadmin = "wbadmin delete catalog" ascii wide nocase
        $bcdedit_recovery = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
        $bcdedit_policy = "bcdedit /set {default} bootstatuspolicy ignoreallfailures" ascii wide nocase
        $crypto = "CryptEncrypt" ascii wide nocase
        $ransom_note = "decrypt your files" ascii wide nocase
    condition:
        2 of ($vssadmin, $wmic_shadow, $wbadmin, $bcdedit_recovery, $bcdedit_policy)
        and 1 of ($crypto, $ransom_note)
}

rule Ransomware_File_Traversal_And_Encryption : ransomware encryption
{
    meta:
        description = "File traversal and write operations combine with encryption APIs"
        confidence = "medium"
    strings:
        $find_first = "FindFirstFileW" ascii wide nocase
        $find_next = "FindNextFileW" ascii wide nocase
        $directory = "GetFileAttributesW" ascii wide nocase
        $crypt = "CryptEncrypt" ascii wide nocase
        $bcrypt = "BCryptEncrypt" ascii wide nocase
        $aes = "AesManaged" ascii wide nocase
        $write_file = "WriteFile" ascii wide nocase
        $rename = "MoveFileExW" ascii wide nocase
    condition:
        1 of ($find_first, $find_next, $directory)
        and 1 of ($crypt, $bcrypt, $aes)
        and 1 of ($write_file, $rename)
}

rule Browser_Credential_Store_Access : credential_access browser
{
    meta:
        description = "Browser credential-store paths occur with decryption and database access"
        confidence = "medium"
    strings:
        $login_database = "Login Data" ascii wide nocase
        $cookies_database = "Cookies" ascii wide nocase
        $local_state = "Local State" ascii wide nocase
        $unprotect = "CryptUnprotectData" ascii wide nocase
        $sqlite = "sqlite3_open" ascii wide nocase
        $browser_path = "\\Google\\Chrome\\User Data\\" ascii wide nocase
    condition:
        $unprotect and 2 of ($login_database, $cookies_database, $local_state, $sqlite, $browser_path)
}

rule PE_Process_Injection_Indicators : pe injection
{
    meta:
        description = "PE contains several remote-process memory or thread manipulation APIs"
        confidence = "medium"
    strings:
        $mz = { 4D 5A }
        $open_process = "OpenProcess" ascii wide nocase
        $virtual_alloc = "VirtualAlloc" ascii wide nocase
        $write_memory = "WriteProcessMemory" ascii wide nocase
        $remote_thread = "CreateRemoteThread" ascii wide nocase
        $queue_apc = "QueueUserAPC" ascii wide nocase
        $nt_write = "NtWriteVirtualMemory" ascii wide nocase
        $set_context = "SetThreadContext" ascii wide nocase
    condition:
        $mz at 0 and 3 of ($open_process, $virtual_alloc, $write_memory,
                            $remote_thread, $queue_apc, $nt_write, $set_context)
}

rule Windows_Multiple_Persistence_Mechanisms : windows persistence
{
    meta:
        description = "Multiple registry, scheduled-task, shortcut, or service persistence indicators occur"
        confidence = "medium"
    strings:
        $run_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $run_once = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide nocase
        $scheduled_task = "schtasks.exe /create" ascii wide nocase
        $scheduled_task_alt = "schtasks /create" ascii wide nocase
        $wscript = "WScript.Shell" ascii wide nocase
        $shortcut = "CreateShortcut" ascii wide nocase
        $service = "sc.exe create" ascii wide nocase
    condition:
        (1 of ($run_key, $run_once) and 1 of ($scheduled_task, $scheduled_task_alt, $wscript, $shortcut, $service))
        or
        (1 of ($scheduled_task, $scheduled_task_alt) and $wscript and $shortcut)
}

rule LNK_PowerShell_Or_Script_Interpreter_Chain : lnk script lolbin
{
    meta:
        description = "LNK content chains to a script interpreter with execution options"
        confidence = "medium"
    strings:
        $lnk_header = { 4C 00 00 00 }
        $wscript = "wscript.exe" ascii wide nocase
        $powershell = "powershell.exe" ascii wide nocase
        $script_extension = ".vbs" ascii wide nocase
        $nologo = "//nologo" ascii wide nocase
        $encoded = "-EncodedCommand" ascii wide nocase
        $hidden = "-WindowStyle Hidden" ascii wide nocase
    condition:
        $lnk_header at 0
        and (($wscript and $script_extension and $nologo)
             or ($powershell and 1 of ($encoded, $hidden)))
}
