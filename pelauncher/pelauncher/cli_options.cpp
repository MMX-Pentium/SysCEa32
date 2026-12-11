#include "stdafx.h"
#include "cli_options.h"
#include "state.h"
#include "wce_window_mode.h"

static std::wstring TrimAsciiWs(const std::wstring& in)
{
    auto isWs = [](wchar_t c) { return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n'; };
    size_t begin = 0;
    size_t end = in.size();
    while (begin < end && isWs(in[begin]))
        ++begin;
    while (end > begin && isWs(in[end - 1]))
        --end;
    return in.substr(begin, end - begin);
}

std::wstring GetLaunchEnvStringW(const WCHAR* name)
{
    if (!name)
        return L"";
    DWORD n = GetEnvironmentVariableW(name, NULL, 0);
    if (n <= 1)
        return L"";
    std::wstring val(n, L'\0');
    DWORD got = GetEnvironmentVariableW(name, &val[0], n);
    if (got == 0 || got >= n)
        return L"";
    val.resize(got);
    return TrimAsciiWs(val);
}

bool ParseBoolEnvValueW(const wchar_t* value)
{
    if (!value)
        return false;
    const std::wstring trimmed = TrimAsciiWs(value);
    return _wcsicmp(trimmed.c_str(), L"1") == 0 || _wcsicmp(trimmed.c_str(), L"true") == 0 ||
        _wcsicmp(trimmed.c_str(), L"on") == 0 || _wcsicmp(trimmed.c_str(), L"yes") == 0;
}

bool GetLaunchEnvBoolW(const WCHAR* name, bool defaultValue)
{
    const std::wstring value = GetLaunchEnvStringW(name);
    if (value.empty())
        return defaultValue;
    return ParseBoolEnvValueW(value.c_str());
}

void AppendQuotedArg(std::wstring& out, LPCWSTR arg)
{
    if (!out.empty())
        out.push_back(L' ');
    if (!arg || !arg[0])
    {
        out.append(L"\"\"");
        return;
    }
    bool needQuote = false;
    for (LPCWSTR p = arg; *p; ++p)
    {
        if (*p == L' ' || *p == L'\t' || *p == L'"')
        {
            needQuote = true;
            break;
        }
    }
    if (!needQuote)
    {
        out.append(arg);
        return;
    }
    out.push_back(L'"');
    size_t backslashes = 0;
    for (LPCWSTR p = arg; *p; ++p)
    {
        if (*p == L'\\')
        {
            ++backslashes;
        }
        else if (*p == L'"')
        {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        }
        else
        {
            if (backslashes)
            {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(*p);
        }
    }
    if (backslashes)
        out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
}

std::wstring JoinQuotedArgs(const std::vector<std::wstring>& args)
{
    std::wstring joined;
    for (const std::wstring& arg : args)
        AppendQuotedArg(joined, arg.c_str());
    return joined;
}

std::wstring FormatScreenSizeSpec(int32_t width, int32_t height)
{
    if (width == 0 && height == 0)
        return L"auto";
    WCHAR buf[32] = { };
    swprintf_s(buf, 32, L"%dx%d", (int)width, (int)height);
    return buf;
}

bool NormalizeScreenSizeSpec(LPCWSTR value, std::wstring& out)
{
    int32_t width = 0;
    int32_t height = 0;
    if (!WceParseScreenSizeStringW(value, &width, &height))
        return false;
    out = FormatScreenSizeSpec(width, height);
    return true;
}

bool ResolveDefaultStub(std::wstring& outPath)
{
    outPath.clear();
    WCHAR modulePath[MAX_PATH] = { };
    if (!GetModuleFileNameW(NULL, modulePath, MAX_PATH))
        return false;

    WCHAR* slash = wcsrchr(modulePath, L'\\');
    if (!slash)
        return false;
    *(slash + 1) = L'\0';

    if (wcscat_s(modulePath, MAX_PATH, L"pelauncher_stub.exe") != 0)
        return false;

    outPath = modulePath;
    return true;
}

bool ResolveDefaultStub(LPWSTR buffer, size_t count)
{
    std::wstring path;
    if (!ResolveDefaultStub(path))
        return false;
    return wcscpy_s(buffer, count, path.c_str()) == 0;
}

static LaunchParseResult MakeError(const std::wstring& message, const wchar_t* hint, bool showUsage)
{
    LaunchParseResult result;
    result.status = LaunchParseResult::Status::Error;
    result.errorMessage = message;
    result.errorHint = hint ? hint : L"";
    result.showUsage = showUsage;
    return result;
}

static std::wstring InvalidScreenSizeMessage(LPCWSTR value)
{
    std::wstring message = L"error: invalid --screen-size value: ";
    message += value ? value : L"";
    return message;
}

static std::wstring InvalidScreenSizeHint()
{
    return L"       expected auto, a preset (qvga, vga, wvga, ...), or <W>x<H> with W,H in 160..4096";
}

static void AddInvalidScreenSizeWarning(LaunchOptions& options, LPCWSTR value)
{
    std::wstring message = L"Warning: invalid --screen-size '";
    message += value ? value : L"";
    message += L"' (use auto, a preset name, or <W>x<H>); ignored.";
    options.warnings.push_back(message);
}

static void AddMissingScreenSizeWarning(LaunchOptions& options)
{
    options.warnings.push_back(L"Warning: --screen-size requires a value; ignored.");
}

LaunchParseResult ParseLaunchCommandLine(int argc, LPWSTR* argv, LaunchCommandLineMode mode)
{
    LaunchParseResult result;
    LaunchOptions& options = result.options;
    const bool console = (mode == LaunchCommandLineMode::Console);
    bool endOfOptions = false;

    for (int i = 0; i < argc; ++i)
    {
        LPCWSTR arg = argv[i];
        if (!arg)
            continue;

        // Everything after the target is passed through untouched.
        if (options.hasTarget)
        {
            options.targetArgs.emplace_back(arg);
            continue;
        }

        if (!endOfOptions && wcscmp(arg, L"--") == 0)
        {
            endOfOptions = true;
            continue;
        }

        if (!endOfOptions)
        {
            if (wcscmp(arg, L"--stub") == 0)
            {
                if (i + 1 < argc)
                {
                    options.stubSpecified = true;
                    options.stubPath = argv[++i];
                }
                else if (console)
                {
                    return MakeError(L"error: --stub requires a path", NULL, true);
                }
                continue;
            }

            if (wcscmp(arg, L"--dll-dir") == 0)
            {
                if (i + 1 < argc)
                    options.extraDllDirs.emplace_back(argv[++i]);
                else if (console)
                    return MakeError(L"error: --dll-dir requires a directory path", NULL, true);
                continue;
            }

            if (wcsncmp(arg, L"--dll-dir=", 10) == 0)
            {
                const wchar_t* dir = arg + 10;
                if (*dir)
                    options.extraDllDirs.emplace_back(dir);
                else if (console)
                    return MakeError(L"error: --dll-dir= requires a directory path", NULL, true);
                continue;
            }

            if (console && (wcscmp(arg, L"--help") == 0 || wcscmp(arg, L"-h") == 0 || wcscmp(arg, L"/?") == 0))
            {
                result.status = LaunchParseResult::Status::HelpRequested;
                return result;
            }

            if (wcscmp(arg, L"--debug") == 0)
            {
                options.debug = true;
                continue;
            }

            if (wcscmp(arg, L"--quiet") == 0)
            {
                options.quiet = true;
                continue;
            }

            if (wcscmp(arg, L"--force-unmap") == 0)
            {
                options.forceUnmap = true;
                continue;
            }

            if (wcscmp(arg, L"--skip-peb64") == 0)
            {
                options.skipPeb64 = true;
                continue;
            }

            if (wcscmp(arg, L"--no-dll-cache") == 0)
            {
                options.disableDllCache = true;
                continue;
            }

            if (wcscmp(arg, L"--clear-dll-cache") == 0)
            {
                options.clearDllCache = true;
                continue;
            }

            if (wcscmp(arg, L"--high-dpi") == 0)
            {
                options.highDpiMode = 1;
                continue;
            }

            if (wcscmp(arg, L"--no-high-dpi") == 0)
            {
                options.highDpiMode = 0;
                continue;
            }

            if (wcscmp(arg, L"--windowed") == 0)
            {
                options.forceWindowedMode = 1;
                continue;
            }

            if (wcscmp(arg, L"--no-windowed") == 0)
            {
                options.forceWindowedMode = 0;
                continue;
            }

            if (wcscmp(arg, L"--screen-size") == 0)
            {
                if (i + 1 < argc)
                {
                    LPCWSTR value = argv[++i];
                    std::wstring normalized;
                    if (NormalizeScreenSizeSpec(value, normalized))
                    {
                        options.screenSizeSpecified = true;
                        options.screenSizeSpec = normalized;
                    }
                    else if (console)
                    {
                        return MakeError(InvalidScreenSizeMessage(value), InvalidScreenSizeHint().c_str(), false);
                    }
                    else
                    {
                        AddInvalidScreenSizeWarning(options, value);
                    }
                }
                else if (console)
                {
                    return MakeError(L"error: --screen-size requires a value (WxH, preset, or auto)", NULL, true);
                }
                else
                {
                    AddMissingScreenSizeWarning(options);
                }
                continue;
            }

            if (wcsncmp(arg, L"--screen-size=", 14) == 0)
            {
                LPCWSTR value = arg + 14;
                std::wstring normalized;
                if (NormalizeScreenSizeSpec(value, normalized))
                {
                    options.screenSizeSpecified = true;
                    options.screenSizeSpec = normalized;
                }
                else if (console)
                {
                    return MakeError(InvalidScreenSizeMessage(value), InvalidScreenSizeHint().c_str(), false);
                }
                else
                {
                    AddInvalidScreenSizeWarning(options, value);
                }
                continue;
            }
        }

        options.hasTarget = true;
        options.target = arg;
    }

    return result;
}

void ApplyLaunchOptionsToState(const LaunchOptions& options)
{
    if (options.stubSpecified)
    {
        wcsncpy(StubPath, options.stubPath.c_str(), MAX_PATH - 1);
        StubPath[MAX_PATH - 1] = L'\0';
    }

    for (const std::wstring& dir : options.extraDllDirs)
        ExtraDllDirs.push_back(dir);

    if (options.debug)
        DebugTraceChild = TRUE;
    if (options.quiet)
        QuietMode = TRUE;
    if (options.forceUnmap)
        ForceUnmapStub = TRUE;
    if (options.skipPeb64)
        SkipPeb64Update = TRUE;
    if (options.disableDllCache)
        DisableDllCache = TRUE;
    if (options.clearDllCache)
        ClearDllCache = TRUE;
    if (options.highDpiMode >= 0)
        HighDpiMode = options.highDpiMode;
    if (options.forceWindowedMode >= 0)
        ForceWindowedMode = options.forceWindowedMode;
    if (options.screenSizeSpecified)
        ScreenSizeSpec = options.screenSizeSpec;
}

void AddLaunchWarning(const std::wstring& text)
{
    if (!PendingLaunchWarning.empty())
        PendingLaunchWarning += L"\r\n";
    PendingLaunchWarning += text;
    OutputDebugStringW((L"PELauncher: " + text + L"\n").c_str());
}
