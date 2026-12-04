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

#include "gui_controls.h"

WNDPROC g_OldKeyEditProc = NULL;
LRESULT CALLBACK KeyEditSubclassProc(HWND hWnd, UINT msg,
                                      WPARAM wParam, LPARAM lParam) {
    switch (msg) {

    case WM_CHAR:
        if (wParam == VK_RETURN) {
            HWND hParent = GetParent(hWnd);
            if (hParent) {
                HWND hBtn = GetDlgItem(hParent, IDC_DECRYPT_BTN);
                if (hBtn && IsWindowEnabled(hBtn)) {
                    SendMessage(hParent, WM_COMMAND,
                                MAKEWPARAM(IDC_DECRYPT_BTN, BN_CLICKED),
                                (LPARAM)hBtn);
                }
            }
            return 0;
        }
        if (wParam == VK_TAB) {
            HWND hParent = GetParent(hWnd);
            if (hParent) {
                SendMessage(hParent, WM_NEXTDLGCTL, 0, 0);
            }
            return 0;
        }
        break;

    case WM_KEYDOWN:
        if (wParam == VK_RETURN && (GetKeyState(VK_CONTROL) & 0x8000)) {
            HWND hParent = GetParent(hWnd);
            if (hParent) {
                HWND hBtn = GetDlgItem(hParent, IDC_DECRYPT_BTN);
                if (hBtn && IsWindowEnabled(hBtn)) {
                    SendMessage(hParent, WM_COMMAND,
                                MAKEWPARAM(IDC_DECRYPT_BTN, BN_CLICKED),
                                (LPARAM)hBtn);
                }
            }
            return 0;
        }
        break;

    case WM_PASTE: {
        if (!OpenClipboard(hWnd)) break;
        HANDLE hData = GetClipboardData(CF_UNICODETEXT);
        if (!hData) { CloseClipboard(); break; }

        const WCHAR *clipStr = (const WCHAR *)GlobalLock(hData);
        if (!clipStr) { CloseClipboard(); break; }

        WCHAR clean[512] = {0};
        size_t ci = 0;
        for (size_t si = 0; clipStr[si] != L'\0' && ci < 510; si++) {
            WCHAR c = clipStr[si];
            if (iswxdigit(c)) {
                clean[ci++] = towlower(c);
            }
        }
        clean[ci] = L'\0';
        GlobalUnlock(hData);
        CloseClipboard();

        DWORD selStart, selEnd;
        SendMessage(hWnd, EM_GETSEL, (WPARAM)&selStart, (LPARAM)&selEnd);
        SendMessage(hWnd, EM_SETSEL, selStart, selEnd);
        SendMessageW(hWnd, EM_REPLACESEL, TRUE, (LPARAM)clean);
        return 0;
    }

    case WM_NCDESTROY:
        SetWindowLongPtrW(hWnd, GWLP_WNDPROC, (LONG_PTR)g_OldKeyEditProc);
        break;
    }

    return CallWindowProcW(g_OldKeyEditProc, hWnd, msg, wParam, lParam);
}
