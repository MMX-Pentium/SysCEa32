#pragma once

// Shared command-line parsing and launch-option helpers for pelauncher (GUI)
// and pelauncher_cli. Both front-ends accept the same option set; the only
// differences are how help and malformed values are reported, selected via
// LaunchCommandLineMode.
//
// Everything before the first positional argument is treated as an option.
// The first positional argument is the target executable; every token after
// it is passed through verbatim to the target. "--" ends option processing
// (the next token, if any, becomes the target).

#include "stdafx.h"

#include <stdint.h>
#include <string>
#include <vector>

enum class LaunchCommandLineMode
{
    // GUI front-end: malformed option values are collected as warnings and
    // the dialog still opens (matching the historical pelauncher.exe parser).
    Gui,
    // Console front-end: malformed option values are fatal (exit code 2) and
    // --help/-h/? requests usage output (matching pelauncher_cli.exe).
    Console,
};

struct LaunchOptions
{
    bool hasTarget = false;
    std::wstring target;
    // Target arguments exactly as split by CommandLineToArgvW; re-quote with
    // AppendQuotedArg when rebuilding a command line.
    std::vector<std::wstring> targetArgs;

    bool stubSpecified = false;
    std::wstring stubPath;
    std::vector<std::wstring> extraDllDirs;

    bool debug = false;
    bool quiet = false;
    bool forceUnmap = false;
    bool skipPeb64 = false;
    bool disableDllCache = false;
    bool clearDllCache = false;

    // -1 = inherit (environment / wcecl.ini), 0 = off, 1 = on.
    int highDpiMode = -1;
    int forceWindowedMode = -1;

    bool screenSizeSpecified = false;
    // Canonical form: L"auto" for 0x0 (explicit disable), else L"<W>x<H>".
    std::wstring screenSizeSpec;

    // Non-fatal diagnostics collected in GUI mode.
    std::vector<std::wstring> warnings;
};

struct LaunchParseResult
{
    enum class Status
    {
        Ok,
        HelpRequested,
        Error,
    };

    Status status = Status::Ok;
    LaunchOptions options;
    // Console-mode error text without a trailing newline.
    std::wstring errorMessage;
    // Optional second console-mode detail line without a trailing newline.
    std::wstring errorHint;
    // Console-mode errors caused by a missing option value also print usage.
    bool showUsage = false;
};

// Parse argv[0..argc-1] (console callers pass argv + 1 / argc - 1 so the
// program name is skipped; the GUI passes the raw command line array).
LaunchParseResult ParseLaunchCommandLine(int argc, LPWSTR* argv, LaunchCommandLineMode mode);

// Serialize one argument using the standard Windows command-line quoting
// rules (the inverse of CommandLineToArgvW): quote when the argument is empty
// or contains space/tab/quote, escape embedded quotes as \", and double any
// run of backslashes that immediately precedes a quote or the closing quote.
void AppendQuotedArg(std::wstring& out, LPCWSTR arg);
std::wstring JoinQuotedArgs(const std::vector<std::wstring>& args);

// Canonical launcher form: L"auto" for 0x0, else L"<W>x<H>".
std::wstring FormatScreenSizeSpec(int32_t width, int32_t height);
// Validate/normalize a --screen-size value via WceParseScreenSizeStringW.
bool NormalizeScreenSizeSpec(LPCWSTR value, std::wstring& out);

// Default stub lives next to the current executable (pelauncher_stub.exe).
bool ResolveDefaultStub(std::wstring& outPath);
bool ResolveDefaultStub(LPWSTR buffer, size_t count);

// Environment helpers: values are trimmed of leading/trailing ASCII
// whitespace; boolean values accept 1/true/on/yes case-insensitively.
std::wstring GetLaunchEnvStringW(const WCHAR* name);
bool ParseBoolEnvValueW(const wchar_t* value);
bool GetLaunchEnvBoolW(const WCHAR* name, bool defaultValue = false);

// Commit parsed options into the shared launcher state (state.h globals).
void ApplyLaunchOptionsToState(const LaunchOptions& options);

// Record a startup warning for the dialog log box (the GUI has no stderr)
// and mirror it to the debugger output.
void AddLaunchWarning(const std::wstring& text);
