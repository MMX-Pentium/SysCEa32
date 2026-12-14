param(
    [string]$BuildDir = "$PSScriptRoot\build",
    [string]$Config = "RelWithDebInfo",
    [switch]$Clean,
    [switch]$Test
)

$ErrorActionPreference = "Stop"
$env:VSLANG = "1033"

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    throw "vswhere.exe not found"
}
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) {
    throw "Visual Studio x64 C++ Build Tools not found"
}
$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"

if ($Clean -and (Test-Path $BuildDir)) {
    Remove-Item -Recurse -Force $BuildDir
}

$cmd = "`"$vcvars`" >nul && cmake -S `"$PSScriptRoot`" -B `"$BuildDir`" -G Ninja -DCMAKE_BUILD_TYPE=$Config && cmake --build `"$BuildDir`""
if ($Test) {
    $cmd += " && ctest --test-dir `"$BuildDir`" --output-on-failure"
}

cmd /c $cmd
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
