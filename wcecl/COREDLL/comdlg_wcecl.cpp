// comdlg_wcecl.cpp : WinCE common file dialog wrappers (GetOpenFileNameW, GetSaveFileNameW, CommDlgExtendedError)
// Phase E Step 5: VFS-aware path translation, struct/flag sanitization, and custom extended error reporting.

#include "stdafx.h"
#include "wce_vfs.h"
#include <commdlg.h>
#include <cderr.h>
#include <cstddef>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>

namespace {

static thread_local DWORD g_wceCommDlgErr = 0;
static thread_local BOOL g_hasCustomCommDlgErr = FALSE;

static void ResetCustomCommDlgError()
{
    g_wceCommDlgErr = 0;
    g_hasCustomCommDlgErr = FALSE;
}

static void SetCustomCommDlgError(DWORD err)
{
    g_wceCommDlgErr = err;
    g_hasCustomCommDlgErr = TRUE;
}

// Sanitize guest OPENFILENAMEW::Flags for desktop GetOpenFileNameW / GetSaveFileNameW.
// - Always adds OFN_NOCHANGEDIR so the desktop dialog cannot mutate host CWD.
// - Strips hook/template/multiselect flags and WinCE-only/unknown bits
//   (OFN_ENABLEHOOK, OFN_ENABLETEMPLATE, OFN_ENABLETEMPLATEHANDLE, OFN_ALLOWMULTISELECT,
//   WinCE OFN_PROJECT = 0x00400000, 0x00800000, 0x00100000, etc.).
static DWORD SanitizeOfnFlags(DWORD guestFlags)
{
    constexpr DWORD kSafeDesktopOfnFlags =
        OFN_READONLY |
        OFN_OVERWRITEPROMPT |
        OFN_HIDEREADONLY |
        OFN_NOCHANGEDIR |
        OFN_SHOWHELP |
        OFN_NOVALIDATE |
        OFN_EXTENSIONDIFFERENT |
        OFN_PATHMUSTEXIST |
        OFN_FILEMUSTEXIST |
        OFN_CREATEPROMPT |
        OFN_SHAREAWARE |
        OFN_NOREADONLYRETURN |
        OFN_NOTESTFILECREATE |
        OFN_NONETWORKBUTTON |
        OFN_NOLONGNAMES |
        OFN_EXPLORER |
        OFN_LONGNAMES |
        OFN_DONTADDTORECENT |
        OFN_FORCESHOWHIDDEN;

    return (guestFlags & kSafeDesktopOfnFlags) | OFN_NOCHANGEDIR;
}

// Build a canonical \Host\<Drive>\... VFS path from a drive-letter host path (e.g. C:\foo\bar or \\?\C:\foo\bar).
// Returns empty string if hostPath is not a drive-letter path.
static std::wstring MakeHostDriveVfsPath(const std::wstring& hostPath)
{
    std::wstring p = hostPath;
    if (p.size() >= 7 && p.compare(0, 4, L"\\\\?\\") == 0 &&
        iswalpha(p[4]) && p[5] == L':' && (p[6] == L'\\' || p[6] == L'/'))
    {
        p.erase(0, 4);
    }

    if (p.size() < 3 || !iswalpha(p[0]) || p[1] != L':' || (p[2] != L'\\' && p[2] != L'/'))
    {
        return std::wstring();
    }

    WCHAR drive = static_cast<WCHAR>(towupper(p[0]));
    std::wstring rest = p.substr(2);
    for (WCHAR& ch : rest)
    {
        if (ch == L'/')
            ch = L'\\';
    }

    std::wstring vfs = L"\\Host\\";
    vfs.push_back(drive);
    vfs += rest;
    return vfs;
}

static BOOL RunCommonFileDialog(LPOPENFILENAMEW lpofn, bool isSave)
{
    ResetCustomCommDlgError();

    if (!lpofn)
    {
        SetCustomCommDlgError(CDERR_INITIALIZATION);
        return FALSE;
    }

    // WinCE 3.0-6.0 OPENFILENAMEW is 76 bytes on 32-bit (up through lpTemplateName),
    // whereas desktop Vista+ OPENFILENAMEW is 88 bytes (adds pvReserved/dwReserved/FlagsEx).
    if (lpofn->lStructSize < offsetof(OPENFILENAMEW, lpTemplateName))
    {
        SetCustomCommDlgError(CDERR_STRUCTSIZE);
        return FALSE;
    }

    if (!lpofn->lpstrFile || lpofn->nMaxFile == 0)
    {
        SetCustomCommDlgError(CDERR_INITIALIZATION);
        return FALSE;
    }

    // Construct a fresh host OPENFILENAMEW; never pass or mutate the guest struct directly.
    OPENFILENAMEW hostOfn = {};
    hostOfn.lStructSize = sizeof(OPENFILENAMEW);
    hostOfn.hwndOwner = lpofn->hwndOwner;
    hostOfn.hInstance = lpofn->hInstance;
    hostOfn.lpstrFilter = lpofn->lpstrFilter;
    if (lpofn->lpstrCustomFilter && lpofn->nMaxCustFilter > 0)
    {
        hostOfn.lpstrCustomFilter = lpofn->lpstrCustomFilter;
        hostOfn.nMaxCustFilter = lpofn->nMaxCustFilter;
    }
    hostOfn.nFilterIndex = lpofn->nFilterIndex;
    hostOfn.lpstrTitle = lpofn->lpstrTitle;
    hostOfn.lpstrDefExt = lpofn->lpstrDefExt;
    hostOfn.Flags = SanitizeOfnFlags(lpofn->Flags);

    // Input path translation: lpstrInitialDir
    std::wstring hostInitialDir;
    if (lpofn->lpstrInitialDir && lpofn->lpstrInitialDir[0] != L'\0')
    {
        VfsResult dirRes = WceVfsResolve(lpofn->lpstrInitialDir, VfsIntent::Lookup);
        if (dirRes.win32Error == ERROR_SUCCESS && !dirRes.hostPath.empty())
        {
            hostInitialDir = dirRes.hostPath;
            hostOfn.lpstrInitialDir = hostInitialDir.c_str();
        }
    }

    // Input path translation: lpstrFile into a generous host buffer.
    DWORD initialBufLen = (lpofn->nMaxFile > 1024u) ? lpofn->nMaxFile : 1024u;
    std::vector<WCHAR> hostFileBuf(initialBufLen, L'\0');

    size_t inLen = wcsnlen(lpofn->lpstrFile, lpofn->nMaxFile);
    if (inLen > 0)
    {
        std::wstring inFile(lpofn->lpstrFile, inLen);
        bool isBareFilename = (inFile.find_first_of(L"\\/:") == std::wstring::npos);

        if (isBareFilename)
        {
            // Keep bare filename verbatim (e.g. "untitled.txt") without resolving against root/CWD.
            if (inFile.size() + 1 > hostFileBuf.size())
                hostFileBuf.resize(inFile.size() + 1, L'\0');
            wmemcpy(hostFileBuf.data(), inFile.c_str(), inFile.size());
            hostFileBuf[inFile.size()] = L'\0';
        }
        else
        {
            VfsResult fileRes = WceVfsResolve(inFile.c_str(), isSave ? VfsIntent::Create : VfsIntent::Read);
            if (fileRes.win32Error == ERROR_SUCCESS && !fileRes.hostPath.empty())
            {
                if (fileRes.hostPath.size() + 1 > hostFileBuf.size())
                    hostFileBuf.resize(fileRes.hostPath.size() + 1, L'\0');
                wmemcpy(hostFileBuf.data(), fileRes.hostPath.c_str(), fileRes.hostPath.size());
                hostFileBuf[fileRes.hostPath.size()] = L'\0';
            }
        }
    }

    hostOfn.lpstrFile = hostFileBuf.data();
    hostOfn.nMaxFile = static_cast<DWORD>(hostFileBuf.size());

    // Invoke native desktop file dialog.
    BOOL ok = isSave ? ::GetSaveFileNameW(&hostOfn) : ::GetOpenFileNameW(&hostOfn);
    if (!ok)
    {
        // User cancelled or host dialog failed; leave lpofn->lpstrFile untouched
        // and let CommDlgExtendedError_WCECL() forward to ::CommDlgExtendedError().
        return FALSE;
    }

    // Output path conversion & validation.
    std::wstring selectedHost(hostFileBuf.data());
    if (selectedHost.empty())
    {
        SetCustomCommDlgError(FNERR_INVALIDFILENAME);
        return FALSE;
    }

    std::wstring outPath = WceHostToVfs(selectedHost, isSave);
    if (outPath.empty())
    {
        outPath = selectedHost;
    }

    if (isSave)
    {
        VfsResult saveCheck = WceVfsResolve(outPath.c_str(), VfsIntent::Create);
        if (saveCheck.win32Error != ERROR_SUCCESS || saveCheck.isReadOnly)
        {
            bool writable = false;
            std::wstring hostFallback = MakeHostDriveVfsPath(selectedHost);
            if (!hostFallback.empty() && hostFallback != outPath)
            {
                VfsResult fbCheck = WceVfsResolve(hostFallback.c_str(), VfsIntent::Create);
                if (fbCheck.win32Error == ERROR_SUCCESS && !fbCheck.isReadOnly)
                {
                    outPath = hostFallback;
                    writable = true;
                }
            }

            if (!writable)
            {
                SetCustomCommDlgError(FNERR_INVALIDFILENAME);
                return FALSE;
            }
        }
    }

    // Short guest buffer check (Win32 FNERR_BUFFERTOOSMALL convention).
    if (outPath.size() + 1 > lpofn->nMaxFile)
    {
        if (lpofn->nMaxFile >= 2)
        {
            size_t reqLen = outPath.size() + 1;
            lpofn->lpstrFile[0] = (reqLen <= 0xFFFFu) ? static_cast<WCHAR>(reqLen) : static_cast<WCHAR>(0xFFFFu);
            lpofn->lpstrFile[1] = L'\0';
        }
        SetCustomCommDlgError(FNERR_BUFFERTOOSMALL);
        return FALSE;
    }

    // Copy converted path back to guest buffer.
    wmemcpy(lpofn->lpstrFile, outPath.c_str(), outPath.size());
    lpofn->lpstrFile[outPath.size()] = L'\0';

    // Recalculate nFileOffset and nFileExtension from outPath.
    size_t lastSlash = outPath.find_last_of(L"\\/");
    size_t fileOffset = (lastSlash == std::wstring::npos) ? 0 : (lastSlash + 1);

    size_t fileExtension = 0;
    size_t lastDot = outPath.rfind(L'.');
    if (lastDot != std::wstring::npos && lastDot >= fileOffset && lastDot + 1 < outPath.size())
    {
        fileExtension = lastDot + 1;
    }

    lpofn->nFileOffset = (fileOffset <= 0xFFFFu) ? static_cast<WORD>(fileOffset) : 0;
    lpofn->nFileExtension = (fileExtension <= 0xFFFFu) ? static_cast<WORD>(fileExtension) : 0;

    // Update filter index and output-relevant flag bits.
    lpofn->nFilterIndex = hostOfn.nFilterIndex;
    constexpr DWORD kOutputOfnFlags = OFN_READONLY | OFN_EXTENSIONDIFFERENT;
    lpofn->Flags = (lpofn->Flags & ~kOutputOfnFlags) | (hostOfn.Flags & kOutputOfnFlags);

    // Populate lpstrFileTitle with basename if requested.
    if (lpofn->lpstrFileTitle && lpofn->nMaxFileTitle > 0)
    {
        const WCHAR* baseName = outPath.c_str() + fileOffset;
        size_t baseLen = outPath.size() - fileOffset;
        size_t maxCopy = static_cast<size_t>(lpofn->nMaxFileTitle) - 1;
        size_t copyLen = (baseLen < maxCopy) ? baseLen : maxCopy;
        if (copyLen > 0)
        {
            wmemcpy(lpofn->lpstrFileTitle, baseName, copyLen);
        }
        lpofn->lpstrFileTitle[copyLen] = L'\0';
    }

    return TRUE;
}

} // namespace

extern "C" BOOL WINAPI GetOpenFileNameW_WCECL(LPOPENFILENAMEW lpofn)
{
    return RunCommonFileDialog(lpofn, false);
}

extern "C" BOOL WINAPI GetSaveFileNameW_WCECL(LPOPENFILENAMEW lpofn)
{
    return RunCommonFileDialog(lpofn, true);
}

extern "C" DWORD WINAPI CommDlgExtendedError_WCECL(void)
{
    if (g_hasCustomCommDlgErr)
    {
        return g_wceCommDlgErr;
    }
    return ::CommDlgExtendedError();
}

// Internal helpers shared with commdlg.dll so COREDLL file dialogs and
// commdlg.dll!CommDlgExtendedError always observe a single TLS error slot.
extern "C" VOID WINAPI WceclSetCommDlgError(BOOL hasCustom, DWORD err)
{
    if (hasCustom)
        SetCustomCommDlgError(err);
    else
        ResetCustomCommDlgError();
}

extern "C" DWORD WINAPI WceclGetCommDlgError(void)
{
    return CommDlgExtendedError_WCECL();
}
