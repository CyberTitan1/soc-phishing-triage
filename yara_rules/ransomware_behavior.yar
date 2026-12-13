rule Ransomware_File_Traversal_Crypto_And_Ransom_Note : ransomware encryption
{
    meta:
        description = "File traversal and cryptographic APIs occur alongside ransom instructions"
        confidence = "high"
    strings:
        $walk_1 = "FindFirstFileW" ascii wide nocase
        $walk_2 = "FindNextFileW" ascii wide nocase
        $walk_3 = "GetFileAttributesW" ascii wide nocase
        $crypto_1 = "CryptEncrypt" ascii wide nocase
        $crypto_2 = "BCryptEncrypt" ascii wide nocase
        $crypto_3 = "AesManaged" ascii wide nocase
        $write_1 = "WriteFile" ascii wide nocase
        $write_2 = "MoveFileExW" ascii wide nocase
        $note_1 = "files have been encrypted" ascii wide nocase
        $note_2 = "decrypt your files" ascii wide nocase
        $note_3 = "payment to decrypt" ascii wide nocase
    condition:
        1 of ($walk_*) and 1 of ($crypto_*) and 1 of ($write_*)
        and 1 of ($note_*)
}

rule Ransomware_Shadow_Copy_And_Recovery_Disruption : ransomware shadow_copy
{
    meta:
        description = "Shadow-copy or recovery tampering is paired with encryption or ransom-note evidence"
        confidence = "high"
    strings:
        $shadow_1 = "vssadmin delete shadows" ascii wide nocase
        $shadow_2 = "wmic shadowcopy delete" ascii wide nocase
        $shadow_3 = "wbadmin delete catalog" ascii wide nocase
        $recovery_1 = "recoveryenabled no" ascii wide nocase
        $recovery_2 = "bootstatuspolicy ignoreallfailures" ascii wide nocase
        $crypto_1 = "CryptEncrypt" ascii wide nocase
        $crypto_2 = "BCryptEncrypt" ascii wide nocase
        $note_1 = "decrypt your files" ascii wide nocase
        $note_2 = "files have been encrypted" ascii wide nocase
    condition:
        (1 of ($shadow_*) or 1 of ($recovery_*))
        and 1 of ($crypto_*, $note_*)
}

rule Ransomware_File_Encryption_And_Rename : ransomware encryption
{
    meta:
        description = "Bulk file enumeration and encryption APIs appear with rename or ransom indicators"
        confidence = "medium"
    strings:
        $walk_1 = "FindFirstFileW" ascii wide nocase
        $walk_2 = "FindNextFileW" ascii wide nocase
        $walk_3 = "GetFileAttributesW" ascii wide nocase
        $crypto_1 = "CryptEncrypt" ascii wide nocase
        $crypto_2 = "BCryptEncrypt" ascii wide nocase
        $crypto_3 = "CryptAcquireContext" ascii wide nocase
        $rename_1 = "MoveFileExW" ascii wide nocase
        $rename_2 = "SetFileInformationByHandle" ascii wide nocase
        $ransom = "README_DECRYPT" ascii wide nocase
        $extension = ".locked" ascii wide nocase
    condition:
        1 of ($walk_*) and 1 of ($crypto_*) and 1 of ($rename_*)
        and 1 of ($ransom, $extension)
}
