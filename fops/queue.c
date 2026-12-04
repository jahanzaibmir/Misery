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

#include "fops_internal.h"
#include <stdlib.h>


void FopsEnqueue(FILEOPS_CTX *ctx, const WCHAR *fullPath) {
    if (!ctx || !fullPath) return;
    size_t pathBytes = (wcslen(fullPath) + 1) * sizeof(WCHAR);
    struct WorkItem *item = (struct WorkItem *)
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(struct WorkItem) + pathBytes);
    if (!item) return;
    memcpy(item->path, fullPath, pathBytes);
    item->next = NULL;
    
    EnterCriticalSection(&ctx->queueLock);
    *ctx->queueTail = item;
    ctx->queueTail = &item->next;
    ctx->queueCount++;
    WakeConditionVariable(&ctx->queueNotEmpty);
    LeaveCriticalSection(&ctx->queueLock);
}
