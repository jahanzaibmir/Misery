#ifndef GUI_STATE_H
#define GUI_STATE_H

#include <windows.h>
#include <stdbool.h>

#define STATE_MAGIC   0x5953524D
#define STATE_VERSION 2

#pragma pack(push, 1)
typedef struct {
    DWORD     magic;
    DWORD     version;
    ULONGLONG timerEndFileTime;
    int       decryptAttempts;
    DWORD     encryptionDone;
    DWORD     exeSize;
    DWORD     checksum;
} MISERY_STATE;
#pragma pack(pop)

bool StateExists(void);
bool StateSave(ULONGLONG timerEnd, int attempts, DWORD encDone);
bool StateLoad(ULONGLONG *timerEnd, int *attempts, DWORD *encDone);
void StateDelete(void);

#endif /* GUI_STATE_H */
