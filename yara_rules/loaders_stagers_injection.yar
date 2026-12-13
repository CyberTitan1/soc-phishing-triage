rule PE_Remote_Process_Injection_And_Network_Staging : loader stager injection pe
{
    meta:
        description = "PE combines remote-process memory manipulation with network staging"
        confidence = "high"
    strings:
        $mz = { 4D 5A }
        $proc_1 = "OpenProcess" ascii wide nocase
        $proc_2 = "VirtualAllocEx" ascii wide nocase
        $proc_3 = "WriteProcessMemory" ascii wide nocase
        $proc_4 = "CreateRemoteThread" ascii wide nocase
        $proc_5 = "NtWriteVirtualMemory" ascii wide nocase
        $proc_6 = "QueueUserAPC" ascii wide nocase
        $net_1 = "URLDownloadToFile" ascii wide nocase
        $net_2 = "WinHttpOpen" ascii wide nocase
        $net_3 = "InternetOpenUrl" ascii wide nocase
    condition:
        $mz at 0 and 3 of ($proc_*) and 1 of ($net_*)
}

rule PE_Reflective_Loading_With_Execution_Transfer : loader stager injection pe
{
    meta:
        description = "PE combines dynamic API resolution, memory permission changes, and execution transfer"
        confidence = "medium"
    strings:
        $mz = { 4D 5A }
        $alloc = "VirtualAlloc" ascii wide nocase
        $protect = "VirtualProtect" ascii wide nocase
        $resolve_1 = "GetProcAddress" ascii wide nocase
        $resolve_2 = "LoadLibraryA" ascii wide nocase
        $thread_1 = "CreateThread" ascii wide nocase
        $thread_2 = "NtCreateThreadEx" ascii wide nocase
        $reflective = "ReflectiveLoader" ascii wide nocase
        $payload_1 = "MZ" ascii
        $payload_2 = "This program cannot be run in DOS mode" ascii
    condition:
        $mz at 0 and $alloc and $protect and 1 of ($resolve_*)
        and 1 of ($thread_*) and 1 of ($reflective, $payload_1, $payload_2)
}

rule Script_Encoded_Payload_To_Memory : loader stager script
{
    meta:
        description = "Script decodes a payload and allocates or writes executable memory"
        confidence = "medium"
    strings:
        $decode_1 = "FromBase64String" ascii wide nocase
        $decode_2 = "Convert.FromBase64String" ascii wide nocase
        $decode_3 = "FromBase64CharArray" ascii wide nocase
        $memory_1 = "VirtualAlloc" ascii wide nocase
        $memory_2 = "VirtualProtect" ascii wide nocase
        $memory_3 = "WriteProcessMemory" ascii wide nocase
        $interop_1 = "Add-Type" ascii wide nocase
        $interop_2 = "DllImport" ascii wide nocase
    condition:
        1 of ($decode_*) and 1 of ($memory_*) and 1 of ($interop_*)
}
