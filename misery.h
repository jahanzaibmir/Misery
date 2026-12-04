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

#ifndef MISERY_H
#define MISERY_H

#include <windows.h>
#include <stdbool.h>

#define MISERY_VERSION  "3.1"
#define MISERY_BUILD_ID "20260721"

typedef struct {
    bool   initialized;
    bool   stealthMode;
    bool   debugDetected;
    HANDLE hMutex;
    DWORD  processID;
} MISERY_GLOBAL_CTX;

extern MISERY_GLOBAL_CTX g_misery;

bool  Misery_InitGlobalContext(void);
void  Misery_CleanupGlobalContext(void);
bool  Misery_IsDebugEnvironment(void);
ULONG GetActiveSystemCpuCount(void);

#endif /* MISERY_H */
