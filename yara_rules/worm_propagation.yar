rule PE_Network_Share_Propagation : worm propagation pe
{
    meta:
        description = "PE combines host discovery, network-share access, and file-copy or remote-service behavior"
        confidence = "medium"
    strings:
        $mz = { 4D 5A }
        $share_1 = "NetShareEnum" ascii wide nocase
        $share_2 = "WNetAddConnection2" ascii wide nocase
        $share_3 = "ADMIN$" ascii wide nocase
        $share_4 = "IPC$" ascii wide nocase
        $copy_1 = "CopyFileW" ascii wide nocase
        $copy_2 = "CopyFileA" ascii wide nocase
        $copy_3 = "WNetOpenEnum" ascii wide nocase
        $remote_service_1 = "OpenSCManager" ascii wide nocase
        $remote_service_2 = "CreateService" ascii wide nocase
        $discovery = "GetLogicalDrives" ascii wide nocase
    condition:
        $mz at 0 and 1 of ($share_*) and 1 of ($copy_*)
        and 1 of ($remote_service_*, $discovery)
}

rule PowerShell_Remote_Share_Propagation : worm propagation script
{
    meta:
        description = "PowerShell combines remote-command execution with SMB-share copying or mapping"
        confidence = "medium"
    strings:
        $ps = "powershell" ascii wide nocase
        $remote_1 = "Invoke-Command" ascii wide nocase
        $remote_2 = "New-PSSession" ascii wide nocase
        $smb_1 = "New-SmbMapping" ascii wide nocase
        $smb_2 = "Get-SmbShare" ascii wide nocase
        $smb_3 = "ADMIN$" ascii wide nocase
        $copy_1 = "Copy-Item" ascii wide nocase
        $copy_2 = "Start-BitsTransfer" ascii wide nocase
    condition:
        $ps and 1 of ($remote_*) and 1 of ($smb_*) and 1 of ($copy_*)
}

rule PE_Removable_Drive_Copy_And_Autorun : worm propagation pe
{
    meta:
        description = "PE combines removable-drive discovery, executable copying, and autorun-related content"
        confidence = "medium"
    strings:
        $mz = { 4D 5A }
        $drive_1 = "GetDriveType" ascii wide nocase
        $drive_2 = "GetLogicalDrives" ascii wide nocase
        $copy_1 = "CopyFileW" ascii wide nocase
        $copy_2 = "SHFileOperation" ascii wide nocase
        $autorun_1 = "autorun.inf" ascii wide nocase
        $autorun_2 = "CreateProcess" ascii wide nocase
        $autorun_3 = "ShellExecute" ascii wide nocase
    condition:
        $mz at 0 and 1 of ($drive_*) and 1 of ($copy_*)
        and 1 of ($autorun_*)
}
