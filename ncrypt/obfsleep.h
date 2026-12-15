#ifndef OBFSLEEP_H
#define OBFSLEEP_H

#include <windows.h>

void ObfRegister(void *ptr, size_t size);
void ObfSleep(DWORD dwMs);
BOOL ObfTimingCheck(void);

#endif
