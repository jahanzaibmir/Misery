/*Author: Jahanzaib Ashraf Mir
Kashmir
CSE GRAD W/S in Cybersecurity
Malware Researcher | Cybersecurity Engineer | Hacker
Copyright © 2026. All Rights Reserved.

This educational script and software is designed
strictly for academic research and defensive analysis.
No part of this script may be reproduced, published, distributed, modified,
sold, rebranded, or executed on any unauthorized systems, networks, or servers,
by any means or in any form, without prior written permission of the copyright owner.

Unauthorized use, deployment, or duplication is strictly prohibited and may result
in severe legal action under applicable copyright and computer crime statutes.

THIS SOFTWARE IS PROVIDED "AS IS" FOR EDUCATIONAL PURPOSES ONLY.
The author assumes zero liability and no responsibility for any misuse, damage,
data loss, or illegal activity resulting from the execution of this code.
Execution against non-consenting target systems is strictly illegal.*/

#ifndef SYSCALL_H
#define SYSCALL_H

#include <windows.h>
#include <stdbool.h>

#define SYSC_STATUS_NOT_RESOLVED  ((NTSTATUS)0xC00000BBL)

bool SyscInit(void);
void SyscCleanup(void);
bool SyscIsAvailable(DWORD funcHash);

NTSTATUS SyscNtProtectVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
NTSTATUS SyscNtAllocateVirtualMemory(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
NTSTATUS SyscNtWriteVirtualMemory(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
NTSTATUS SyscNtQueryInformationProcess(HANDLE, ULONG, PVOID, ULONG, PULONG);
NTSTATUS SyscNtSetInformationProcess(HANDLE, ULONG, PVOID, ULONG);
NTSTATUS SyscNtClose(HANDLE);
NTSTATUS SyscNtTraceEvent(HANDLE, ULONG, ULONG, PVOID);

NTSTATUS SyscNtCreateSection(PHANDLE, ACCESS_MASK, PVOID, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
NTSTATUS SyscNtMapViewOfSection(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T,
                                PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
NTSTATUS SyscNtUnmapViewOfSection(HANDLE, PVOID);

NTSTATUS SyscNtCreateFile(PHANDLE, ACCESS_MASK, PVOID, PVOID, PLARGE_INTEGER,
                          ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
NTSTATUS SyscNtOpenFile(PHANDLE, ACCESS_MASK, PVOID, PVOID, ULONG, ULONG);

#endif /* SYSCALL_H */
