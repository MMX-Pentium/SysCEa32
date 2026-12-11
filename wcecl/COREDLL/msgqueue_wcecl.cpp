// msgqueue_wcecl.cpp : Phase F COREDLL implementations:
// WinCE Point-to-Point Message Queue
// (6 functions + SleepTillTick + WceMsgQueueCloseIfOwned)

#include "stdafx.h"
#include <algorithm>
#include <cstring>
#include <cwctype>
#include <deque>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

// ============================================================================
// WinCE Point-to-Point Message Queue + SleepTillTick
// ============================================================================

struct WCE_MSGQUEUEOPTIONS
{
    DWORD dwSize;
    DWORD dwFlags;       // MSGQUEUE_NOPRECOMMIT=1, MSGQUEUE_ALLOW_BROKEN=2
    DWORD dwMaxMessages; // 0 = unlimited
    DWORD cbMaxMessage;
    BOOL  bReadAccess;
};

struct WCE_MSGQUEUEINFO
{
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwMaxMessages;
    DWORD cbMaxMessage;
    DWORD dwCurrentMessages;
    DWORD dwMaxQueueMessages;
    WORD  wNumReaders;
    WORD  wNumWriters;
};

namespace {

constexpr DWORD kWceMsgQueueMsgAlert = 0x00000001;

struct QueueMsg
{
    std::vector<BYTE> data;
    DWORD flags = 0;
};

struct WceMsgQueue
{
    SRWLOCK lock = SRWLOCK_INIT;
    CONDITION_VARIABLE cvReadable = CONDITION_VARIABLE_INIT;
    CONDITION_VARIABLE cvWritable = CONDITION_VARIABLE_INIT;

    std::wstring canonicalName;
    DWORD dwFlags = 0;
    DWORD dwMaxMessages = 0;
    DWORD cbMaxMessage = 0;
    DWORD dwMaxQueueMessages = 0;
    WORD  wNumReaders = 0;
    WORD  wNumWriters = 0;

    std::deque<QueueMsg> messages;
    std::vector<HANDLE> readerEvents;
    std::vector<HANDLE> writerEvents;
};

struct OpenQueueHandle
{
    std::shared_ptr<WceMsgQueue> queue;
    std::shared_ptr<bool> closed;
    HANDLE hEvent = NULL;
    BOOL bReadAccess = FALSE;
};

struct MsgQueueRegistry
{
    SRWLOCK lock = SRWLOCK_INIT;
    std::unordered_map<std::wstring, std::shared_ptr<WceMsgQueue>> namedQueues;
    std::unordered_map<HANDLE, OpenQueueHandle> handleMap;
};

static MsgQueueRegistry& GetMqRegistry()
{
    // Intentionally heap-allocated and never destroyed to avoid static
    // destruction order issues during DLL unload / process exit.
    static MsgQueueRegistry* s_registry = new MsgQueueRegistry();
    return *s_registry;
}

static std::wstring NormalizeQueueName(LPCWSTR lpszName)
{
    if (!lpszName || !lpszName[0])
    {
        return std::wstring();
    }
    std::wstring out;
    for (LPCWSTR p = lpszName; *p != L'\0'; ++p)
    {
        out.push_back(static_cast<wchar_t>(std::towlower(*p)));
    }
    return out;
}

static void UpdateQueueEventsLocked(WceMsgQueue* q)
{
    const bool readable = !q->messages.empty();
    const bool writable = (q->dwMaxMessages == 0) || (q->messages.size() < q->dwMaxMessages);

    for (HANDLE ev : q->readerEvents)
    {
        if (readable)
            ::SetEvent(ev);
        else
            ::ResetEvent(ev);
    }

    for (HANDLE ev : q->writerEvents)
    {
        if (writable)
            ::SetEvent(ev);
        else
            ::ResetEvent(ev);
    }
}

static HANDLE AttachQueueHandleLocked(
    MsgQueueRegistry& reg,
    const std::shared_ptr<WceMsgQueue>& q,
    BOOL bReadAccess)
{
    ::AcquireSRWLockExclusive(&q->lock);

    if (bReadAccess ? (q->wNumReaders == 0xFFFF) : (q->wNumWriters == 0xFFFF))
    {
        ::ReleaseSRWLockExclusive(&q->lock);
        ::SetLastError(ERROR_TOO_MANY_OPEN_FILES);
        return NULL;
    }

    const bool initialState = bReadAccess
        ? (!q->messages.empty())
        : (q->dwMaxMessages == 0 || q->messages.size() < q->dwMaxMessages);

    HANDLE hEvent = ::CreateEventW(NULL, TRUE, initialState ? TRUE : FALSE, NULL);
    if (!hEvent)
    {
        ::ReleaseSRWLockExclusive(&q->lock);
        return NULL;
    }

    if (bReadAccess)
    {
        q->readerEvents.push_back(hEvent);
        ++q->wNumReaders;
    }
    else
    {
        q->writerEvents.push_back(hEvent);
        ++q->wNumWriters;
    }

    OpenQueueHandle open;
    open.queue = q;
    open.closed = std::make_shared<bool>(false);
    open.hEvent = hEvent;
    open.bReadAccess = bReadAccess ? TRUE : FALSE;

    reg.handleMap.emplace(hEvent, std::move(open));

    ::ReleaseSRWLockExclusive(&q->lock);
    return hEvent;
}

static bool LookupQueueHandle(HANDLE hMsgQ, OpenQueueHandle& out)
{
    if (!hMsgQ || hMsgQ == INVALID_HANDLE_VALUE)
    {
        return false;
    }
    MsgQueueRegistry& reg = GetMqRegistry();
    ::AcquireSRWLockShared(&reg.lock);
    auto it = reg.handleMap.find(hMsgQ);
    if (it == reg.handleMap.end())
    {
        ::ReleaseSRWLockShared(&reg.lock);
        return false;
    }
    out = it->second;
    ::ReleaseSRWLockShared(&reg.lock);
    return true;
}

static BOOL CloseMsgQueueInternal(HANDLE hMsgQ, BOOL setErrorIfNotFound)
{
    if (!hMsgQ || hMsgQ == INVALID_HANDLE_VALUE)
    {
        if (setErrorIfNotFound)
        {
            ::SetLastError(ERROR_INVALID_HANDLE);
        }
        return FALSE;
    }

    MsgQueueRegistry& reg = GetMqRegistry();
    OpenQueueHandle open;

    ::AcquireSRWLockExclusive(&reg.lock);
    auto it = reg.handleMap.find(hMsgQ);
    if (it == reg.handleMap.end())
    {
        ::ReleaseSRWLockExclusive(&reg.lock);
        if (setErrorIfNotFound)
        {
            ::SetLastError(ERROR_INVALID_HANDLE);
        }
        return FALSE;
    }
    open = std::move(it->second);
    reg.handleMap.erase(it);

    WceMsgQueue* q = open.queue.get();
    ::AcquireSRWLockExclusive(&q->lock);
    *open.closed = true;
    if (open.bReadAccess)
    {
        if (q->wNumReaders > 0)
        {
            --q->wNumReaders;
        }
        auto& evs = q->readerEvents;
        evs.erase(std::remove(evs.begin(), evs.end(), open.hEvent), evs.end());
    }
    else
    {
        if (q->wNumWriters > 0)
        {
            --q->wNumWriters;
        }
        auto& evs = q->writerEvents;
        evs.erase(std::remove(evs.begin(), evs.end(), open.hEvent), evs.end());
    }
    const bool noHandlesLeft = (q->wNumReaders == 0 && q->wNumWriters == 0);
    ::WakeAllConditionVariable(&q->cvReadable);
    ::WakeAllConditionVariable(&q->cvWritable);
    ::ReleaseSRWLockExclusive(&q->lock);

    if (noHandlesLeft && !q->canonicalName.empty())
    {
        auto nit = reg.namedQueues.find(q->canonicalName);
        if (nit != reg.namedQueues.end() && nit->second.get() == q)
        {
            reg.namedQueues.erase(nit);
        }
    }

    ::ReleaseSRWLockExclusive(&reg.lock);

    ::CloseHandle(open.hEvent);
    return TRUE;
}

} // namespace

extern "C" {

HANDLE WINAPI CreateMsgQueue_WCECL(LPCWSTR lpszName, WCE_MSGQUEUEOPTIONS* lpOptions)
{
    if (!lpOptions ||
        lpOptions->dwSize < sizeof(WCE_MSGQUEUEOPTIONS) ||
        lpOptions->cbMaxMessage == 0)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }

    const std::wstring canonicalName = NormalizeQueueName(lpszName);
    MsgQueueRegistry& reg = GetMqRegistry();

    ::AcquireSRWLockExclusive(&reg.lock);

    std::shared_ptr<WceMsgQueue> q;
    DWORD resultErr = ERROR_SUCCESS;
    bool newlyInsertedNamed = false;

    if (!canonicalName.empty())
    {
        auto it = reg.namedQueues.find(canonicalName);
        if (it != reg.namedQueues.end())
        {
            q = it->second;
            resultErr = ERROR_ALREADY_EXISTS;
        }
    }

    if (!q)
    {
        q = std::make_shared<WceMsgQueue>();
        q->canonicalName = canonicalName;
        q->dwFlags = lpOptions->dwFlags;
        q->dwMaxMessages = lpOptions->dwMaxMessages;
        q->cbMaxMessage = lpOptions->cbMaxMessage;
        if (!canonicalName.empty())
        {
            reg.namedQueues.emplace(canonicalName, q);
            newlyInsertedNamed = true;
        }
    }

    HANDLE hEvent = AttachQueueHandleLocked(reg, q, lpOptions->bReadAccess != FALSE);
    if (!hEvent)
    {
        DWORD err = ::GetLastError();
        if (newlyInsertedNamed)
        {
            reg.namedQueues.erase(canonicalName);
        }
        ::ReleaseSRWLockExclusive(&reg.lock);
        ::SetLastError(err);
        return NULL;
    }

    ::ReleaseSRWLockExclusive(&reg.lock);
    ::SetLastError(resultErr);
    return hEvent;
}

HANDLE WINAPI OpenMsgQueue_WCECL(HANDLE hSrcProc, HANDLE hMsgQ, WCE_MSGQUEUEOPTIONS* lpOptions)
{
    (void)hSrcProc;
    if (!lpOptions || lpOptions->dwSize < sizeof(WCE_MSGQUEUEOPTIONS))
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if (!hMsgQ || hMsgQ == INVALID_HANDLE_VALUE)
    {
        ::SetLastError(ERROR_INVALID_HANDLE);
        return NULL;
    }

    MsgQueueRegistry& reg = GetMqRegistry();
    ::AcquireSRWLockExclusive(&reg.lock);

    auto it = reg.handleMap.find(hMsgQ);
    if (it == reg.handleMap.end())
    {
        ::ReleaseSRWLockExclusive(&reg.lock);
        ::SetLastError(ERROR_INVALID_HANDLE);
        return NULL;
    }

    std::shared_ptr<WceMsgQueue> q = it->second.queue;
    HANDLE hNewEvent = AttachQueueHandleLocked(reg, q, lpOptions->bReadAccess != FALSE);
    DWORD err = hNewEvent ? ERROR_SUCCESS : ::GetLastError();

    ::ReleaseSRWLockExclusive(&reg.lock);
    ::SetLastError(err);
    return hNewEvent;
}

BOOL WINAPI ReadMsgQueue_WCECL(
    HANDLE hMsgQ,
    LPVOID lpBuffer,
    DWORD cbBufferSize,
    LPDWORD lpNumberOfBytesRead,
    DWORD dwTimeout,
    DWORD* pdwFlags)
{
    if (!lpNumberOfBytesRead || !pdwFlags || (cbBufferSize > 0 && !lpBuffer))
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    OpenQueueHandle open;
    if (!LookupQueueHandle(hMsgQ, open))
    {
        ::SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    if (!open.bReadAccess)
    {
        ::SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }

    WceMsgQueue* q = open.queue.get();
    ::AcquireSRWLockExclusive(&q->lock);

    bool timedOut = false;
    const ULONGLONG startTick = (dwTimeout != 0 && dwTimeout != INFINITE) ? ::GetTickCount64() : 0;

    while (!(*open.closed) && q->messages.empty())
    {
        if (dwTimeout == 0 || timedOut)
        {
            ::ReleaseSRWLockExclusive(&q->lock);
            ::SetLastError(ERROR_TIMEOUT);
            return FALSE;
        }

        DWORD waitMs = INFINITE;
        if (dwTimeout != INFINITE)
        {
            const ULONGLONG elapsed = ::GetTickCount64() - startTick;
            if (elapsed >= dwTimeout)
            {
                ::ReleaseSRWLockExclusive(&q->lock);
                ::SetLastError(ERROR_TIMEOUT);
                return FALSE;
            }
            waitMs = static_cast<DWORD>(dwTimeout - elapsed);
        }

        if (!::SleepConditionVariableSRW(&q->cvReadable, &q->lock, waitMs, 0))
        {
            if (::GetLastError() == ERROR_TIMEOUT)
            {
                timedOut = true;
            }
        }
    }

    if (*open.closed)
    {
        ::ReleaseSRWLockExclusive(&q->lock);
        ::SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    const QueueMsg& front = q->messages.front();
    const DWORD msgSize = static_cast<DWORD>(front.data.size());

    if (msgSize > cbBufferSize)
    {
        if (cbBufferSize > 0 && lpBuffer)
        {
            std::memcpy(lpBuffer, front.data.data(), cbBufferSize);
        }
        *lpNumberOfBytesRead = cbBufferSize;
        *pdwFlags = front.flags;
        ::ReleaseSRWLockExclusive(&q->lock);
        ::SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    if (msgSize > 0 && lpBuffer)
    {
        std::memcpy(lpBuffer, front.data.data(), msgSize);
    }
    *lpNumberOfBytesRead = msgSize;
    *pdwFlags = front.flags;

    q->messages.pop_front();
    UpdateQueueEventsLocked(q);
    ::WakeAllConditionVariable(&q->cvWritable);

    ::ReleaseSRWLockExclusive(&q->lock);
    return TRUE;
}

BOOL WINAPI WriteMsgQueue_WCECL(
    HANDLE hMsgQ,
    LPVOID lpBuffer,
    DWORD cbDataSize,
    DWORD dwTimeout,
    DWORD dwFlags)
{
    if (cbDataSize > 0 && !lpBuffer)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    OpenQueueHandle open;
    if (!LookupQueueHandle(hMsgQ, open))
    {
        ::SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    if (open.bReadAccess)
    {
        ::SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }

    WceMsgQueue* q = open.queue.get();
    ::AcquireSRWLockExclusive(&q->lock);

    if (cbDataSize > q->cbMaxMessage)
    {
        ::ReleaseSRWLockExclusive(&q->lock);
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    bool timedOut = false;
    const ULONGLONG startTick = (dwTimeout != 0 && dwTimeout != INFINITE) ? ::GetTickCount64() : 0;

    while (!(*open.closed) && q->dwMaxMessages > 0 && q->messages.size() >= q->dwMaxMessages)
    {
        if (dwTimeout == 0 || timedOut)
        {
            ::ReleaseSRWLockExclusive(&q->lock);
            ::SetLastError(ERROR_TIMEOUT);
            return FALSE;
        }

        DWORD waitMs = INFINITE;
        if (dwTimeout != INFINITE)
        {
            const ULONGLONG elapsed = ::GetTickCount64() - startTick;
            if (elapsed >= dwTimeout)
            {
                ::ReleaseSRWLockExclusive(&q->lock);
                ::SetLastError(ERROR_TIMEOUT);
                return FALSE;
            }
            waitMs = static_cast<DWORD>(dwTimeout - elapsed);
        }

        if (!::SleepConditionVariableSRW(&q->cvWritable, &q->lock, waitMs, 0))
        {
            if (::GetLastError() == ERROR_TIMEOUT)
            {
                timedOut = true;
            }
        }
    }

    if (*open.closed)
    {
        ::ReleaseSRWLockExclusive(&q->lock);
        ::SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    QueueMsg msg;
    msg.flags = dwFlags;
    if (cbDataSize > 0)
    {
        const BYTE* bytes = static_cast<const BYTE*>(lpBuffer);
        msg.data.assign(bytes, bytes + cbDataSize);
    }

    if (dwFlags & kWceMsgQueueMsgAlert)
    {
        q->messages.push_front(std::move(msg));
    }
    else
    {
        q->messages.push_back(std::move(msg));
    }

    if (q->messages.size() > q->dwMaxQueueMessages)
    {
        q->dwMaxQueueMessages = static_cast<DWORD>(q->messages.size());
    }

    UpdateQueueEventsLocked(q);
    ::WakeAllConditionVariable(&q->cvReadable);

    ::ReleaseSRWLockExclusive(&q->lock);
    return TRUE;
}

BOOL WINAPI GetMsgQueueInfo_WCECL(HANDLE hMsgQ, WCE_MSGQUEUEINFO* lpInfo)
{
    if (!lpInfo || lpInfo->dwSize < sizeof(WCE_MSGQUEUEINFO))
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    OpenQueueHandle open;
    if (!LookupQueueHandle(hMsgQ, open))
    {
        ::SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    WceMsgQueue* q = open.queue.get();
    ::AcquireSRWLockShared(&q->lock);

    lpInfo->dwFlags = q->dwFlags;
    lpInfo->dwMaxMessages = q->dwMaxMessages;
    lpInfo->cbMaxMessage = q->cbMaxMessage;
    lpInfo->dwCurrentMessages = static_cast<DWORD>(q->messages.size());
    lpInfo->dwMaxQueueMessages = q->dwMaxQueueMessages;
    lpInfo->wNumReaders = q->wNumReaders;
    lpInfo->wNumWriters = q->wNumWriters;

    ::ReleaseSRWLockShared(&q->lock);
    return TRUE;
}

BOOL WINAPI CloseMsgQueue_WCECL(HANDLE hMsgQ)
{
    return CloseMsgQueueInternal(hMsgQ, TRUE);
}

BOOL WceMsgQueueCloseIfOwned(HANDLE h)
{
    return CloseMsgQueueInternal(h, FALSE);
}

void WINAPI SleepTillTick_WCECL(void)
{
    ::Sleep(1);
}

} // extern "C"
