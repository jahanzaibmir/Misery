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

#ifndef GUI_TYPES_H
#define GUI_TYPES_H

#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <process.h>
#include <shlobj.h>
#include <ctype.h>

#define CLR_LEFT_PANEL       RGB(20,   8,  12)
#define CLR_RIGHT_PANEL      RGB(28,  28,  34)
#define CLR_TEXT_PRIMARY      RGB(216, 216, 224)
#define CLR_TEXT_SECONDARY    RGB(148, 148, 162)
#define CLR_TEXT_MUTED        RGB(90,  90, 105)
#define CLR_ACCENT_RED        RGB(200,  42,  42)
#define CLR_ACCENT_RED_DIM    RGB(130,  28,  28)
#define CLR_SEPARATOR         RGB(50,  50,  60)
#define CLR_INPUT_BG          RGB(38,  38,  46)
#define CLR_INPUT_TEXT        RGB(170, 215, 170)
#define CLR_WHITE             RGB(238, 238, 242)
#define CLR_TIMER_RED         RGB(220,  30,  30)

#define CLR_BTN_GREEN         RGB(36, 148,  56)
#define CLR_BTN_GREEN_HOVER   RGB(46, 175,  70)
#define CLR_BTN_GREEN_PRESS   RGB(24, 108,  38)
#define CLR_BTN_GREEN_DIS     RGB(48,  70,  54)
#define CLR_BTN_CLOSE         RGB(48,  48,  56)
#define CLR_BTN_CLOSE_HOVER   RGB(64,  64,  72)
#define CLR_BTN_CLOSE_PRESS   RGB(34,  34,  40)

#define WC_RANSOM            L"MiseryRansomNote"
#define WIN_TITLE            L"MISERY"

#define LEFT_PANEL_W         300

#define IDC_CLOSE            1001
#define IDC_DECRYPT_KEY      1002
#define IDC_DECRYPT_BTN      1003
#define IDC_STATUS           1004
#define IDC_TIMER            1005
#define IDC_ATTEMPTS         1006
#define IDC_PROGRESS         2005

#define WM_DECRYPT_DONE      (WM_APP + 1)

#define MAX_DECRYPT_ATTEMPTS 10

typedef struct {
    char key[256];
    HWND hWnd;
} DECRYPT_THREAD_PARAMS;

extern HBRUSH g_hbrLeftPanel;
extern HBRUSH g_hbrRightPanel;
extern HBRUSH g_hbrInput;
extern HBRUSH g_hbrAccent;
extern HBRUSH g_hbrSeparator;

extern HFONT g_hFontHead;
extern HFONT g_hFontSub;
extern HFONT g_hFontBody;
extern HFONT g_hFontSmall;
extern HFONT g_hFontMono;
extern HFONT g_hFontLogo;
extern HFONT g_hFontTimer;
extern HFONT g_hFontSection;

extern ULONGLONG g_timerEndFileTime;
extern int       g_decryptAttempts;
extern WNDPROC   g_OldKeyEditProc;

#endif /* GUI_TYPES_H */
