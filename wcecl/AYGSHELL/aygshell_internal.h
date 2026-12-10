// Shared declarations for the modularized aygshell.dll compatibility shim.
#ifndef WCECL_AYGSHELL_INTERNAL_H
#define WCECL_AYGSHELL_INTERNAL_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <commctrl.h>
#include <shlwapi.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "wce_window_mode.h"
#include "wce_dynload.h"
#include "wce_ui_helpers.h"

// WinCE aygshell.h definitions
#define SHCMBF_EMPTYBAR          0x01
#define SHCMBF_HIDDEN            0x02
#define SHCMBF_HIDESIPBUTTON     0x04
#define SHCMBF_COLORBK           0x08
#define SHCMBF_HMENU             0x10

#define SHCMBM_SETSUBMENU        0x0590
#define SHCMBM_GETSUBMENU        0x0591
#define SHCMBM_GETMENU           0x0592
#define SHCMBM_OVERRIDEKEY       (WM_USER + 403)

#define SHIDIM_FLAGS             0x0001
#define SHIDIF_DONEBUTTON        0x0001
#define SHIDIF_SIZEDLG           0x0002
#define SHIDIF_SIZEDLGFULLSCREEN 0x0004
#define SHIDIF_SIPDOWN           0x0008
#define SHIDIF_FULLSCREENNOMENUBAR 0x0010
#define SHIDIF_EMPTYMENU         0x0020

#define SHDB_SHOW                1
#define SHDB_HIDE                2
#define SHDB_SHOWCANCEL          4

#define SHFS_SHOWTASKBAR         1
#define SHFS_HIDETASKBAR         2
#define SHFS_SHOWSIPBUTTON       4
#define SHFS_HIDESIPBUTTON       8
#define SHFS_SHOWSTARTICON       16
#define SHFS_HIDESTARTICON       32

#define SPI_SETSIPINFO           224
#define SPI_GETSIPINFO           225

// WinCE sipapi.h SipPreference states.
#define SIP_UP                   0
#define SIP_DOWN                 1
#define SIP_FORCEDOWN            2
#define SHA_INPUTDIALOG          0x0001
#define SHRG_RETURNCMD           0x0001
#define GN_CONTEXTMENU           1000

struct WCE_SHMENUBARINFO {
    DWORD     cbSize;
    HWND      hwndParent;
    DWORD     dwFlags;
    UINT      nToolBarId;
    HINSTANCE hInstRes;
    int       nBmpId;
    int       cBmpImages;
    HWND      hwndMB;
    COLORREF  clrBk;
};

struct WCE_SHINITDLGINFO {
    DWORD dwMask;
    HWND  hDlg;
    DWORD dwFlags;
};

struct WCE_SHACTIVATEINFO {
    DWORD cbSize;
    HWND  hwndLastFocus;
    UINT  fSipUp : 1;
    UINT  fSipOnDeactivation : 1;
    UINT  fActive : 1;
    UINT  fReserved : 29;
};

struct WCE_SIPINFO {
    DWORD cbSize;
    DWORD fdwFlags;
    RECT  rcVisibleDesktop;
    RECT  rcSipRect;
    DWORD dwImDataSize;
    void* pvImData;
};

struct WCE_SHRGINFO {
    DWORD cbSize;
    HWND  hwndClient;
    POINT ptDown;
    DWORD dwFlags;
};

struct WCE_NMRGINFO {
    NMHDR hdr;
    POINT ptAction;
    DWORD dwItemSpec;
};

// Global module handle installed once by DllMain in aygshell_dll.cpp.
extern HMODULE g_hModule;

// Window classes are registered by the menu-bar translation unit at DLL
// attach time and again from SHInitExtraControls. The menu-bar window class
// registration includes the WCE_SHMENUBAR, SIPPREF and CAPEDIT classes.
void RegisterPocketPcClasses(HINSTANCE hInst);

// Implemented by the window helpers (aygshell_window.cpp); used by
// SHCreateMenuBar before attaching an application menu to the parent.
void RemoveSyntheticCaptionOk(HWND hwnd);

// COREDLL SIP service resolvers (defined in aygshell_dll.cpp) shared with the
// fullscreen/dialog helpers in aygshell_window.cpp.
typedef BOOL (WINAPI *PFN_SipShowIM)(DWORD);
typedef BOOL (WINAPI *PFN_SipGetInfo)(WCE_SIPINFO*);
typedef BOOL (WINAPI *PFN_SipSetInfo)(const WCE_SIPINFO*);

struct CoredllSipProcs {
    PFN_SipShowIM  pSipShowIM;
    PFN_SipGetInfo pSipGetInfo;
    PFN_SipSetInfo pSipSetInfo;
};

void EnsureCoredllSipProcs(CoredllSipProcs* procs);

extern "C" {
BOOL WINAPI SHSipInfo_WCE(UINT uiAction, UINT uiParam, PVOID pvParam, UINT fWinIni);
BOOL WINAPI SHSipPreference_WCE(HWND hwnd, int st);
HBITMAP WINAPI SHLoadImageFile_WCE(LPCWSTR pszFileName);
}

#endif // WCECL_AYGSHELL_INTERNAL_H
