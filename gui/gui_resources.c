#include "gui_resources.h"

/* Author: Jahanzaib Ashraf Mir
Malware Researcher | Cybersecurity Engineer | Hacker
Copyright © 2026. All Rights Reserved.

No part of this script may be reproduced,published,
distributed, modified,or executed on any unauthorized systems,
networks, or servers, by any means or in any form,
without the prior written permission of the copyright owner.
Unauthorized use, deployment, or duplication is strictly prohibited and may result in legal action.*/

HBRUSH  g_hbrLeftPanel  = NULL;
HBRUSH  g_hbrRightPanel = NULL;
HBRUSH  g_hbrInput      = NULL;
HBRUSH  g_hbrAccent     = NULL;
HBRUSH  g_hbrSeparator  = NULL;

HFONT   g_hFontHead     = NULL;
HFONT   g_hFontSub      = NULL;
HFONT   g_hFontBody     = NULL;
HFONT   g_hFontSmall    = NULL;
HFONT   g_hFontMono     = NULL;
HFONT   g_hFontLogo     = NULL;
HFONT   g_hFontTimer    = NULL;
HFONT   g_hFontSection  = NULL;

void CreateResources(void) {
    g_hbrLeftPanel  = CreateSolidBrush(CLR_LEFT_PANEL);
    g_hbrRightPanel = CreateSolidBrush(CLR_RIGHT_PANEL);
    g_hbrInput      = CreateSolidBrush(CLR_INPUT_BG);
    g_hbrAccent     = CreateSolidBrush(CLR_ACCENT_RED);
    g_hbrSeparator  = CreateSolidBrush(CLR_SEPARATOR);

    LOGFONTW lf;
    ZeroMemory(&lf, sizeof(lf));
    lf.lfQuality = CLEARTYPE_QUALITY;

    wcscpy(lf.lfFaceName, L"Segoe UI");
    lf.lfHeight = -28; lf.lfWeight = FW_BOLD;
    g_hFontHead = CreateFontIndirectW(&lf);

    lf.lfHeight = -15; lf.lfWeight = FW_NORMAL;
    g_hFontSub = CreateFontIndirectW(&lf);

    lf.lfHeight = -14;
    g_hFontBody = CreateFontIndirectW(&lf);

    lf.lfHeight = -12; lf.lfWeight = FW_BOLD;
    g_hFontSmall = CreateFontIndirectW(&lf);

    lf.lfHeight = -16;
    g_hFontSection = CreateFontIndirectW(&lf);

    lf.lfHeight = -36;
    g_hFontLogo = CreateFontIndirectW(&lf);

    wcscpy(lf.lfFaceName, L"Consolas");
    lf.lfHeight = -13; lf.lfWeight = FW_NORMAL;
    g_hFontMono = CreateFontIndirectW(&lf);

    lf.lfHeight = -48; lf.lfWeight = FW_BOLD;
    g_hFontTimer = CreateFontIndirectW(&lf);
}

void DestroyResources(void) {
    if (g_hbrLeftPanel)  DeleteObject(g_hbrLeftPanel);
    if (g_hbrRightPanel) DeleteObject(g_hbrRightPanel);
    if (g_hbrInput)      DeleteObject(g_hbrInput);
    if (g_hbrAccent)     DeleteObject(g_hbrAccent);
    if (g_hbrSeparator)  DeleteObject(g_hbrSeparator);
    if (g_hFontHead)     DeleteObject(g_hFontHead);
    if (g_hFontSub)      DeleteObject(g_hFontSub);
    if (g_hFontBody)     DeleteObject(g_hFontBody);
    if (g_hFontSmall)    DeleteObject(g_hFontSmall);
    if (g_hFontMono)     DeleteObject(g_hFontMono);
    if (g_hFontLogo)     DeleteObject(g_hFontLogo);
    if (g_hFontTimer)    DeleteObject(g_hFontTimer);
    if (g_hFontSection)  DeleteObject(g_hFontSection);

    g_hbrLeftPanel = g_hbrRightPanel = g_hbrInput = NULL;
    g_hbrAccent = g_hbrSeparator = NULL;
    g_hFontHead = g_hFontSub = g_hFontBody = g_hFontSmall = NULL;
    g_hFontMono = g_hFontLogo = g_hFontTimer = g_hFontSection = NULL;
}
