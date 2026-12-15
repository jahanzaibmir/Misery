#!/usr/bin/env python3
"""
djb2 hash generator for API resolver constants.
Computes hashes for module names (case insensitive) and function names (case sensitive).
"""

import sys

def djb2(s):
    """Case-sensitive djb2 hash (for export/function names)."""
    h = 5381
    for c in s:
        h = ((h << 5) + h + ord(c)) & 0xFFFFFFFF
    return h

def djb2_i(s):
    """Case-insensitive djb2 hash (for module names)."""
    h = 5381
    for c in s.lower():
        h = ((h << 5) + h + ord(c)) & 0xFFFFFFFF
    return h

MODULES = [
    "ntdll.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "advapi32.dll",
    "amsi.dll",
    "wldp.dll",
    "user32.dll",
    "shell32.dll",
    "shlwapi.dll",
]

FUNCTIONS_NTDLL = [
    "EtwEventWrite",
    "NtQueryInformationProcess",
    "NtSetInformationProcess",
    "NtAllocateVirtualMemory",
    "NtProtectVirtualMemory",
    "NtWriteVirtualMemory",
    "NtCreateFile",
    "NtClose",
    "NtOpenFile",
    "NtMapViewOfSection",
    "NtUnmapViewOfSection",
    "NtCreateSection",
    "NtTraceEvent",
    "LdrLoadDll",
    "RtlInitUnicodeString",
]

FUNCTIONS_KERNEL32 = [
    "LoadLibraryA",
    "VirtualProtect",
    "VirtualAlloc",
    "VirtualFree",
    "CreateFileA",
    "WriteFile",
    "ReadFile",
    "CloseHandle",
    "GetLastError",
    "GetCurrentProcess",
    "GetProcessHeap",
    "HeapAlloc",
    "HeapFree",
    "DeviceIoControl",
    "CreateProcessA",
    "GetModuleFileNameA",
    "CreateToolhelp32Snapshot",
    "Process32First",
    "Process32Next",
    "AddVectoredExceptionHandler",
    "RemoveVectoredExceptionHandler",
    "GetFileAttributesA",
    "MoveFileExA",
    "DeleteFileA",
    "SetFileAttributesA",
    "GetFileSize",
    "GetTempPathA",
    "WideCharToMultiByte",
    "MultiByteToWideChar",
    "SecureZeroMemory",
]

FUNCTIONS_ADVAPI32 = [
    "RegCreateKeyExA",
    "RegSetValueExA",
    "RegOpenKeyExA",
    "RegCloseKey",
    "OpenSCManagerA",
    "OpenServiceA",
    "ControlService",
    "ChangeServiceConfigA",
    "DeleteService",
    "CloseServiceHandle",
    "CryptAcquireContextA",
    "CryptGenRandom",
    "CryptReleaseContext",
    "CryptImportKey",
    "CryptEncrypt",
    "CryptDestroyKey",
]

FUNCTIONS_AMSI = [
    "AmsiScanBuffer",
]

FUNCTIONS_WLDP = [
    "WldpIsClassInApprovedList",
]

FUNCTIONS_USER32 = [
    "MessageBoxA",
]

FUNCTIONS_SHELL32 = [
    "SHGetFolderPathA",
]

def emit_defines(label, names, case_insensitive=False):
    hasher = djb2_i if case_insensitive else djb2
    prefix = "H_MOD_" if case_insensitive else "H_FN_"
    print(f"\n/* {label} */")
    for name in names:
        h = hasher(name)
        tag = name.replace(".", "_").upper()
        if case_insensitive:
            tag = tag.replace("_DLL", "")
        print(f"#define {prefix}{tag:<42s} 0x{h:08X}u")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--check":
        name = sys.argv[2]
        print(f"djb2(\"{name}\")       = 0x{djb2(name):08X}")
        print(f"djb2_i(\"{name}\")     = 0x{djb2_i(name):08X}")
        sys.exit(0)

    emit_defines("Module hashes (case-insensitive)", MODULES, case_insensitive=True)
    emit_defines("ntdll.dll exports", FUNCTIONS_NTDLL)
    emit_defines("kernel32.dll exports", FUNCTIONS_KERNEL32)
    emit_defines("advapi32.dll exports", FUNCTIONS_ADVAPI32)
    emit_defines("amsi.dll exports", FUNCTIONS_AMSI)
    emit_defines("wldp.dll exports", FUNCTIONS_WLDP)
    emit_defines("user32.dll exports", FUNCTIONS_USER32)
    emit_defines("shell32.dll exports", FUNCTIONS_SHELL32)
