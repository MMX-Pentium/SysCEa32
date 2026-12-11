// Shared declarations for the modularized commctrl.dll compatibility shim.
//
// The CommandBar/CommandBands, DSA/DPA and MRU implementations live in their
// own translation units; this shim has no cross-translation-unit static state.
#ifndef WCECL_COMMCTRL_INTERNAL_H
#define WCECL_COMMCTRL_INTERNAL_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <prsht.h>
#include <stdlib.h>
#include <new>
#include <string>
#include <vector>

#include "wce_dpa_dsa.h"
#include "wce_ui_helpers.h"

#ifndef TB_ADDTOOLTIPS_WCE
// WinCE commctrl.h defines CommandBar_AddToolTips as SendMessage(hwndCB, WM_USER + 81, ...)
#define TB_ADDTOOLTIPS_WCE (WM_USER + 81)
#endif

#ifndef CMDBAR_HELP
#define CMDBAR_HELP 0x0001
#endif
#ifndef CMDBAR_OK
#define CMDBAR_OK 0x0002
#endif

#endif // WCECL_COMMCTRL_INTERNAL_H
