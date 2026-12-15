#ifndef SECENC_H
#define SECENC_H

#include <windows.h>
#include <stdbool.h>

bool SecEncInit(void);
void SecEncSleep(void);
void SecEncWake(void);
bool SecEncIsAsleep(void);

#endif
