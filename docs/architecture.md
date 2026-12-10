# WCECL-and-PELauncher-for-ARMNT 全体設計アーキテクチャ

本ドキュメントでは、**WCECL-and-PELauncher-for-ARMNT** の全体構造、各コンポーネントの責務、主要な ABI／セマンティクス互換ブリッジ、ホスト互換ポリシーと High-DPI、仮想ファイルシステム（VFS）、DLL 名前空間解決、およびビルド・検証パイプラインを解説します。

PE ローディングと A32/Thumb-2 実行機構の基礎については [Windows CE PE 読み込み・ネイティブ実行の基本原理](pe_loading_principles.md) を参照してください。

---

## 1. システム全体図とコンポーネント構成

```mermaid
flowchart TD
    User["User / CLI / GUI"] --> Launcher["pelauncher.exe / pelauncher_cli.exe"]
    Launcher --> PECheck["PE Validation + R5 CLR Guard + PE32 Patcher"]
    Launcher --> PrePatch["PrePatchTargetWceImports -> Persistent DLL Cache (store + apps/gen)"]
    PrePatch --> Stub["pelauncher_stub.exe (Suspended -> Target Image)"]
    Stub --> ARMNT["Windows on ARM SysArm32 / native ARM32 (ntdll + OS DLLs)"]
    ARMNT --> Shims["WCECL Native ARMNT Shims (A32 Veneers)"]
    Shims --> Core["COREDLL.dll (VEH + VFS + HKLM Reg + SoftFloat + Win32/CRT)"]
    Shims --> Subsys["17 Subsystem Shims (commctrl / commdlg / doclist / aygshell / gx / wceshc / ws2 / winsock / toolhelp / wceiphlp / wceinet / ceshell / cellcore / wceshlw / wce32 / wceoleau / wceurl)"]
    ARMNT --> AppDLLs["Patched Bundled WinCE DLLs (.wce_tr DllMain)"]
    Core --> App["Target WinCE ARM Application"]
    Subsys --> App
    AppDLLs --> App
```

### ディレクトリ構成

| パス | 役割 |
|---|---|
| [common/](../common/) | `pelauncher` / `COREDLL` 共通の WinCE PE 変換（[wce_pe_patcher.h](../common/wce_pe_patcher.h)）、2 層永続 DLL キャッシュ基盤（[wce_dll_cache.h](../common/wce_dll_cache.h)）、および物理アーキテクチャ事実とホストプロファイル／quirk を分離する [wce_host_platform.h](../common/wce_host_platform.h) |
| [pelauncher/pelauncher/](../pelauncher/pelauncher/) | RunPE コア（[loader.cpp](../pelauncher/pelauncher/loader.cpp)）、PE 解析・パッチ（[pe_image.cpp](../pelauncher/pelauncher/pe_image.cpp)）、2 層キャッシュステージング（[wce_staging.cpp](../pelauncher/pelauncher/wce_staging.cpp)）、デバッグトレーサ（[debug_trace.cpp](../pelauncher/pelauncher/debug_trace.cpp)）、GUI フロントエンド（[ui.cpp](../pelauncher/pelauncher/ui.cpp), [pelauncher.cpp](../pelauncher/pelauncher/pelauncher.cpp)） |
| [pelauncher/pelauncher_cli/](../pelauncher/pelauncher_cli/) | CLI フロントエンド（[main.cpp](../pelauncher/pelauncher_cli/main.cpp): `--debug`, `--quiet`, `--stub`, `--dll-dir`, `--force-unmap`, `--skip-peb64`, `--no-dll-cache`, `--clear-dll-cache`, `--high-dpi`, `--no-high-dpi`） |
| [pelauncher/pelauncher_stub/](../pelauncher/pelauncher_stub/) | `ImageBase=0x10000000` に配置される軽量ホストスタブ EXE |
| [wcecl/COREDLL/](../wcecl/COREDLL/) | WinCE 中核シム `COREDLL.dll`（1,890 WinCE エクスポート + 内部ヘルパ 4：VEH、ARM ソフトフロート、VFS、`HKLM` VirtualStore、Win32/UCRT/GDI/音声/IME ラッパー） |
| [wcecl/COMMCTRL/](../wcecl/COMMCTRL/) | `commctrl.dll`（103 エクスポート：`CommandBar_*`, `CommandBands_*`, `DSA_*`/`DPA_*`, `Init*` 18 API, Common Controls） |
| [wcecl/COMMDLG/](../wcecl/COMMDLG/) | `commdlg.dll`（9 エクスポート：`ChooseColor`/`ChooseFontW`/`PageSetupDlgW`/`PrintDlg`/`CommDlgExtendedError` `@1..@5`、`GetOpenFileNameW`/`GetSaveFileNameW` は `COREDLL` へ委譲） |
| [wcecl/DOCLIST/](../wcecl/DOCLIST/) | `doclist.dll`（1 エクスポート：`@1 DocList_Create`、Pocket PC Document List コントロール＋`mfcce300.dll` 依存解消） |
| [wcecl/AYGSHELL/](../wcecl/AYGSHELL/) | `aygshell.dll`（429 エクスポート：Pocket PC シェル UI・メニューバー・WIC 画像デコード、`@2..@232`＋全基準エクスポート） |
| [wcecl/GX/](../wcecl/GX/) | `gx.dll`（24 エクスポート：GAPI 16bpp RGB565 DIBSection フレームバッファ＋キーマッピング、`@1..@12`） |
| [wcecl/SHCORE/](../wcecl/SHCORE/) | `wceshc.dll`（45 エクスポート：Desktop `SHCore.dll` との衝突を避ける WinCE `shcore.dll` `@1..@31` 専用シム） |
| [wcecl/WS2/](../wcecl/WS2/) | `ws2.dll`（82）/ `winsock.dll`（35）（Winsock 互換ブリッジ、`IPPROTO_IP` 変換、`dnsapi` ALPC ウォームアップ、`getaddrinfo` ベースレガシー名前解決） |
| [wcecl/TOOLHELP/](../wcecl/TOOLHELP/) | `toolhelp.dll`（14 エクスポート：プロセス／スレッド／ヒープスナップショット） |
| [wcecl/IPHLPAPI/](../wcecl/IPHLPAPI/) | `wceiphlp.dll`（63 エクスポート：Desktop `iphlpapi.dll` 衝突回避・動的転送シム） |
| [wcecl/WININET/](../wcecl/WININET/) | `wceinet.dll`（167 エクスポート：Desktop `wininet.dll` 衝突回避・動的転送＋FTP ローカルファイル VFS 変換） |
| [wcecl/CESHELL/](../wcecl/CESHELL/) | `ceshell.dll`（86 エクスポート：A32 インターワーク `IMalloc` vtable veneer、PIDL/`IL*`、シェルヘルパ） |
| [wcecl/CELLCORE/](../wcecl/CELLCORE/) | `cellcore.dll`（101 エクスポート：Connection Manager 常時接続 NIC エミュレーション＋セルラー RIL 安全失敗スタブ） |
| [wcecl/SHLWAPI/](../wcecl/SHLWAPI/) | `wceshlw.dll`（172 エクスポート：Desktop `shlwapi.dll` 衝突回避・文字列/URL/パス/レジストリ/IE 序数ブリッジ） |
| [wcecl/OLE32/](../wcecl/OLE32/) | `wce32.dll`（41 エクスポート：Desktop `ole32.dll` 衝突回避・COM/Storage 転送＋`CoTaskMemSize`＋VFS `CoLoadLibrary`） |
| [wcecl/OLEAUT32/](../wcecl/OLEAUT32/) | `wceoleau.dll`（231 エクスポート：Desktop `oleaut32.dll` 衝突回避・`BSTR`/`VARIANT`/`SAFEARRAY`＋38 個の soft-float↔VFP ABI ブリッジ） |
| [wcecl/URLMON/](../wcecl/URLMON/) | `wceurl.dll`（54 エクスポート：Desktop `urlmon.dll` 衝突回避・URL モニカ/`CoInternet*`/`URLDownloadToFile*` VFS 変換） |
| [scripts/](../scripts/) | [gen_coredll_def.py](../scripts/gen_coredll_def.py)（A32 veneer + `.def` 生成）、[check_wce_imports.py](../scripts/check_wce_imports.py)（静的インポート検証）、[api_audit.py](../scripts/api_audit.py)（API 互換性・基準エクスポート監査）、[ce_diff_compare.py](../scripts/ce_diff_compare.py)（実 CE 差分比較） |

---

## 2. ネイティブ ARMNT シム層（18 DLL）

WinCE アプリや同梱 DLL が参照する OS 標準 DLL は、実 WinCE DLL（PSL カーネルトラップや Desktop 同名 DLL 衝突により Windows 11 ではそのまま動作不可）ではなく、すべて `llvm-mingw` (`armv7-w64-mingw32-g++ -shared -static`) でビルドした **18 個のネイティブ ARMNT シム DLL** に置き換えて実行します（`ws2.dll` と `winsock.dll` を別 DLL として数え、`commdlg.dll` / `doclist.dll` を含む。WinCE 基準エクスポート 3,499 / 3,499 = 100.0% カバー、`MissExp=0 / MissOrd=0 / OrdMis=0`）。

| 出力 (`dist/`) | 実装方針と主な機能 | 序数・衝突対策 |
|---|---|---|
| `COREDLL.dll` | Win32 API、UCRT（`_wfopen`/`_wfsopen` 含む全 CRT）、ARM ソフトフロート `@2000..@2053`、VEH（A32/KData/SWP/CP15/終了 PSL）、VFS、`HKLM` VirtualStore レジストリオーバーレイ、擬似ハンドル／スレッド優先度、`waveOut*` (WASAPI+Null)、暗号/MsgQueue/StrSafe 等を実装。 | WinCE SDK / CE6 ROM 基準準拠の厳密な序数公開。`std::nothrow` (`@1647`) 等は `DATA` 指定。 |
| `commctrl.dll` | Desktop `ToolbarWindow32` + `ReBarWindow32` + `SetMenu` 上に `CommandBar_*` / `CommandBands_*` を構築。自己完結型 `DSA_*`/`DPA_*`、`Init*` 18 種、Common Controls 転送を実装。 | `@4 CommandBar_Create` 等の確定序数と名前を公開。 |
| `commdlg.dll` | Desktop `comdlg32.dll` 上に WinCE コモンダイアログを実装。`ChooseColor` / `ChooseFontW` / `PageSetupDlgW` / `PrintDlg` はフック／テンプレート指定を除去して安全に転送し、68 バイト WinCE `PRINTDLG` と 66 バイト Desktop `PRINTDLGW` を `cbStruct` で判別。`GetOpenFileNameW` / `GetSaveFileNameW` は `COREDLL.dll` の VFS 対応実装へ委譲し、`CommDlgExtendedError` は `COREDLL.dll` と単一 TLS で共有。 | `@1..@5` の WinCE ROM 序数に加え、`ChooseColorW` / `PrintDlgW` 等の名前エイリアスを公開。 |
| `doclist.dll` | Pocket PC Document List (`@1 DocList_Create`) を `SysListView32` と VFS フォルダ列挙で実装し、`mfcce300.dll` 依存アプリを起動可能にする。 | Desktop 同名 DLL なし。ROM 序数 `@1` 一致。 |
| `aygshell.dll` | `SHCreateMenuBar` / `SHInitDialog` / `SHDoneButton` / `SHFullScreen` / `SHSipInfo` 等に加え、`SHLoadImageFile` / `SHLoadImageResource` で BMP/PNG/JPG/GIF リソースを WIC 経由デコード。 | `@2..@232` 含む実 WinCE EAT 準拠で固定。**`ole32.dll` は動的ロード（`LOAD_LIBRARY_SEARCH_SYSTEM32`）**し同梱 CE `ole32.dll` との混線を防止。 |
| `gx.dll` | 16-bit `BI_BITFIELDS` (`RGB565`) DIBSection をフレームバッファとして確保し、`GXEndDraw` で `BitBlt` 転送。 | `@1..@12` を MS `gx.dll` 辞書順に統一し、C++ 装飾名と平文名の双方を公開。 |
| `wceshc.dll` | WinCE `shcore.dll` の `Path*` API（`@1..@31`）を実装。ファイル存在・ディレクトリ判定は `COREDLL.dll!GetFileAttributesW` 経由で VFS を通過。 | Desktop `SysArm32\SHCore.dll` との衝突回避（`shcore.dll -> wceshc.dll`）。 |
| `ws2.dll` / `winsock.dll` | Desktop `ws2_32.dll` へのソケット互換ブリッジ。WinCE `IPPROTO_IP` 1.1 オプション番号変換、`WSAStartup` 初回時の `dnsapi.dll` ALPC ウォームアップ（外部パケット 0）、`getaddrinfo` ベースの `gethostbyname` / `gethostbyaddr` / `WSAAsyncGetHostByName` を実装。 | Winsock 1.1 / 2.x 双方の WinCE 序数・シンボルを提供。 |
| `toolhelp.dll` | `CreateToolhelp32Snapshot` / `Process32*` / `Thread32*` / `Heap32*` 系 API を実装。 | WinCE ToolHelp 固有 `th32MemoryUsage` 等を考慮した構造体変換。 |
| `wceiphlp.dll` | WinCE `iphlpapi.dll`（63 API）を `LOAD_LIBRARY_SEARCH_SYSTEM32` 経由で Desktop `iphlpapi.dll` へ動的転送。 | Desktop `iphlpapi.dll` との衝突回避（`iphlpapi.dll -> wceiphlp.dll`）。 |
| `wceinet.dll` | WinCE `wininet.dll`（167 API）を Desktop `wininet.dll` へ動的転送。`FtpGetFile*` / `FtpPutFile*` はローカルファイルパスに VFS 変換を適用。 | Desktop `wininet.dll` との衝突回避（`wininet.dll -> wceinet.dll`）。 |
| `ceshell.dll` | WinCE シェル API（86 API）を提供。`SHGetMalloc` が返す `IMalloc` は全 9 メソッドに A32 インターワーキング veneer を付与。 | 実 CE6 ROM 版の CEDB 依存を回避するネイティブシム。 |
| `cellcore.dll` | Connection Manager（`ConnMgrEstablishConnection*`, `ConnMgrQueryDetailedStatus`, `ConnMgrRegisterForStatusChangeNotification` 等）で常時接続 Ethernet NIC を報告し、セルラー RIL 88 API は安全な失敗スタブを返却。 | 101 個の固定序数を実 WinCE 基準に一致。 |
| `wceshlw.dll` | WinCE `shlwapi.dll`（172 API）を Desktop `shlwapi.dll` 等へ動的転送（`Path*` VFS・`SHReg*`・`wnsprintf*` 可変長引数・IE 序数含む）。 | Desktop `shlwapi.dll` との衝突回避（`shlwapi.dll -> wceshlw.dll`）。 |
| `wce32.dll` | WinCE `ole32.dll`（41 API）を Desktop `ole32.dll` へ動的転送。`CoTaskMemSize` 補完および `CoLoadLibrary` の VFS/WinCE PE 連携を実装。 | Desktop `ole32.dll` との衝突回避（`ole32.dll -> wce32.dll`）。 |
| `wceoleau.dll` | WinCE `oleaut32.dll`（231 API）を Desktop `oleaut32.dll` へ動的転送。`float`/`double` を引数・戻り値に含む 38 関数に soft-float↔VFP ABI ブリッジを適用。 | Desktop `oleaut32.dll` との衝突回避（`oleaut32.dll -> wceoleau.dll`）。 |
| `wceurl.dll` | WinCE `urlmon.dll`（54 API）を Desktop `urlmon.dll` へ動的転送。`RegisterMediaTypesW` ANSI ブリッジおよび `URLDownloadToFileA/W` の VFS ローカルパス変換を実装。 | Desktop `urlmon.dll` との衝突回避（`urlmon.dll -> wceurl.dll`）。 |

> **`commdlg.dll` の位置付け**: Desktop 側の対応 DLL は `comdlg32.dll` であり同名衝突がないため、4.2 節の 7 種の別名リダイレクト対象には含まれません。シムの `GetOpenFileNameW` / `GetSaveFileNameW` は `COREDLL.dll` の VFS 対応実装を共有し、エラー状態も `CommDlgExtendedError` で一貫して返します。

---

## 3. 主要な ABI / セマンティクス互換ブリッジ

A32/Thumb-2 の呼び出し遷移（20 バイト整列 veneer / 12 バイト直接 veneer）だけでは解決しない、WinCE と Desktop ARMNT 間の ABI・意味論の差異を以下のブリッジで吸収しています。

### 3.1 ソフトウェア浮動小数点と整数除算 (`wcecl/COREDLL/arm_rt_wcecl.cpp`, `wcecl/OLEAUT32/oleaut32_dll.cpp`)
- WinCE ARMv4/ARMv4I は **soft-float AAPCS**（`float` は `r0..r3`、`double` は `r0:r1` ペア）を使用する一方、Desktop ARMNT は **VFP hard-float (`s0`/`d0`)** を使用します。
- `COREDLL.dll` の `@2000..@2053` ARM コンパイラヘルパ（`__adds`, `__muls`, `__divd`, `__rt_sdiv`, `__rt_sdiv64by64`, `__dtoi64` 等）および `wceoleau.dll` の `Var*FromR4`/`R8`・`VarR4`/`R8From*` 等 38 関数を、C++ 側で `uint32_t` / `uint64_t` ビット列として受け渡し内部で `memcpy` 変換・演算して返すことで、コンパイラ属性に依存しない ABI ブリッジを実現しています。

### 3.2 構造体戻り値 ABI と COM vtable A32 veneer (`wcecl/GX/gx_dll.cpp`, `wcecl/CESHELL/ceshell_dll.cpp`)
- WinCE ARM MSVC コンパイラは 4 バイト超の構造体戻り値関数に対し、隠しポインタを **`R0` で渡すだけでなく、戻り時にも同じポインタを `R0` に返す**ことを呼び出し規約として要求します。Clang ARMNT の通常の構造体値返し（`sret`）は戻り時に `R0` を破壊するため、`GXGetDisplayProperties` 呼び出し直後に NULL 逆参照が発生していました。
- `GXGetDisplayProperties_WCE(GXDisplayProperties* out)`（24 バイト）および `GXGetDefaultKeys_WCE(GXKeyList* out, int iOptions)`（96 バイト）を明示ポインタ引数＋ポインタ返却とすることで、アセンブリを書かずに WinCE ARM のバイナリ契約を完全に満たしています。
- `ceshell.dll!SHGetMalloc` が返す `IMalloc` COM vtable では、各メソッドポインタに A32 インターワーキング veneer（`bit0=0`）を配置し、ARMv4 ゲストが `mov lr, pc; mov pc, rN` で間接呼出ししても Thumb-2 本体へ安全に遷移できるようにしています（20 バイト整列 veneer の詳細は 3.4 節）。

### 3.3 構造体サイズ・ハンドル・フラグ差の吸収
- **`GetSystemPowerStatusEx` (`@715`)**: Desktop `GetSystemPowerStatus`（引数 1 つ・12 バイト）と異なり **引数 2 つ・24 バイト構造体**。第 2 バッテリー欄を `BATTERY_FLAG_HIGH` 等で安全に埋めて返却。
- **`RasEnumConnections` (`@353`)**: WinCE `RASCONN` は **52 バイト**（`RAS_MaxEntryName=20`）であり、Desktop `RASCONNW` (~1340B) に転送すると即メモリ破壊するため、独立互換実装として安全応答を返却。
- **`_setmode` (`@1187`) と `_fileno` (`@1124`)**: WinCE の `_fileno(FILE*)` は Win32 `HANDLE` を返しますが、Desktop UCRT の `::_setmode(fd, mode)` に `HANDLE` をそのまま渡すと無効パラメータ例外でプロセスが即死します。`_setmode_WCECL` では stdio ハンドルのみ fd `0..2` に写像し、通常ファイル `HANDLE` に対しては安全に `_O_BINARY` 等を返すガードを入れています。
- **`GetSystemMemoryDivision` / `SetSystemMemoryDivision` (`@336`/`@337`)**: Desktop Windows に存在しない「Object Store と Program RAM のページ分割」（1 ページ = 4096B、合計 256MB 相当・符号付きオーバーフロー回避の 512MB 以下上限）をスレッドセーフな仮想状態として共有管理。`SetSystemMemoryDivision` は `BOOL` ではなく `DWORD` (`SYSMEM_CHANGED=0` / `SYSMEM_FAILED=3`) を返します。
- **`LocalAlloc` / `GlobalAlloc`**: WinCE のヒープ設計（`LMEM_MOVEABLE` がロック必須でない挙動等）との差を吸収するため、`LMEM_MOVEABLE` をストリップして直接アクセス可能な固定メモリとして割り当て。
- **スレッド・擬似ハンドル・音声・UI**:
  - `CloseHandle` / `WaitForSingleObject` / `WaitForMultipleObjects`: WinCE 擬似ハンドル `0x41` (`GetCurrentThread`), `0x42` (`GetCurrentProcess`) や VFS Find ハンドル・MsgQueue ハンドルを識別。`WaitForMultipleObjects` では `DuplicateHandle(..., SYNCHRONIZE)` で実ハンドルへ一時変換して待機可能にしています。
  - `GetThreadPriority` / `SetThreadPriority` / `CeSetThreadPriority`: Desktop `-15..+15` と WinCE 独自スケール（`0..7` / `0..255`）を相互変換。
  - `waveOut*`: WASAPI 共有モード PCM 出力を基本としつつ、未対応環境・形式でもタイマー駆動の Null フォールバックによりゲームループ（`MM_WOM_DONE` / `waveOutGetPosition`）を停止させません。
  - `GetSysColor`: `0x40000000` (`SYS_COLOR_INDEX_FLAG`) 付き `HBRUSH` と色インデックスの変換に対応。

### 3.4 A32 インターワーキングと 8 バイトスタック整列 veneer（[scripts/gen_coredll_def.py](../scripts/gen_coredll_def.py)）
WinCE ARMv4（eVC4）の呼出規約は `SP` の 4 バイト境界しか保証しませんが、ARMNT AAPCS と native ARM32 カーネル（Windows RT 8.1、Windows 10 Mobile / IoT ARM32 等）は ABI 境界で `SP` の 8 バイト整列を要求します。たとえば `NtQueryInformationFile` の `ProbeForWrite(alignment=8)` や NEON 64-bit メモリアクセスは、`SP % 8 == 4` のまま呼び出すと `STATUS_DATATYPE_MISALIGNMENT (0x80000002)` を返します。そこで全コードエクスポートを A32 veneer 化し、**整列済みなら直行、`SP % 8 == 4` のときだけ整列ヘルパへ分岐**します。

- **20 バイト整列 veneer（通常エクスポート）**: `ldr r12,[pc,#8]`（Thumb-2 ターゲット、`bit0=1`）／`tst sp,#4`／`bxeq r12`（`SP % 8 == 0` はそのまま Thumb-2 へ）／`b __wce_a32_align_call*`／`.long <thumb_target>`。A32 で入って `bx` で Thumb-2 へ遷移し、A32 呼出元へは A32 のまま戻ります。
- **共有ヘルパ 2 種**:
  - `__wce_a32_align_call0`（16 バイト / 4 命令）: `push {lr}; blx r12; pop {lr}; bx lr`。0〜4 個の 32-bit スカラー／ポインタ引数だけを取るホット API（Win32/CRT/GDI/CommCtrl の約 235 関数）用で、TEB 読取もスタックコピーも行いません。
  - `__wce_a32_align_call`（196 バイト / 49 命令）: `push {r4-r9,lr}` 後に TEB（`mrc p15,0,r5,c13,c0,2`）の `StackBase` / `StackLimit` を読み、`orig_sp` から 128 バイト以上空いていれば `sub sp,#128` ＋ **4 ワード × 8 回の `ldmia`/`stmia` ブルストコピー（分岐ループなし、128 バイト）** で引数領域を複製して `blx r12`。`StackBase` 近傍では残量、TEB 外のカスタムスタックでは現在の 4KB ページ残量を最大 128 バイトにクランプし、`bic #3` したループコピーへフォールバックします（最大 32 DWORD のスタック引数）。
  - このヘルパは ARMNT `.pdata`/`.xdata` を生成しないため `RtlVirtualUnwind` は veneer フレームで停止しますが、WinCE ゲスト側も ARMNT `.pdata` を持たず、VEH は SEH より先に動くため実害はありません。
- **12 バイト直接 veneer**: 呼出元の `SP`/`LR` を直接検査・復元する関数（`setjmp` / `longjmp` / `_alloca_probe`→`__chkstk` / `_except_handler4_common` / `__CxxFrameHandler` / `_CxxThrowException` / `RaiseException` / `RtlUnwind` / `RtlCaptureContext` および `__rt_*`）は、フレームを挟まない `ldr r12,[pc,#0]; bx r12; .long <target>` を使います。例外送出系を整列ヘルパ経由にすると、呼出元の `LR`／コンテキストが veneer フレームに隠れるためです。
- **COM vtable の整列 veneer**: `ceshell.dll!SHGetMalloc` の `IMalloc` 9 メソッドは、共有 4 命令ヘルパ `__a32_imalloc_align_call0` と 20 バイト整列 veneer を vtable に並べ、`bit0=0` の A32 エントリとして公開します。
- Makefile は veneer が整列を保証するため **`-mstackrealign` を付けません**（全ラッパーへのフレームポインタ／スピル混入を回避）。

---

## 4. 仮想ファイルシステム（VFS）と DLL 解決機構

### 4.1 WinCE 仮想パス空間とオーバーレイ FS（[wce_vfs.cpp](../wcecl/COREDLL/wce_vfs.cpp)）
WinCE にはドライブ文字（`C:\` 等）がなく、すべてのパスが `\`（ルート）配下に配置されます。`WceVfsResolve` は操作種別（`Lookup` / `Read` / `Write` / `Create` / `Delete` / `Enumerate`）に応じて、ホストファイルシステムを汚染しないよう安全に写像します。

| WinCE 仮想パス | ホスト側の実体 (`WCECL_ROOT` 既定: `%LOCALAPPDATA%\WCECL\root`) | マウント種別 |
|---|---|---|
| `\My Documents\...` | ユーザーの Documents フォルダ（取得不能時は `WCECL_ROOT\My Documents`） | Direct |
| `\Temp\...` | `%TEMP%`（または `WCECL_ROOT\Temp`） | Direct |
| `\Windows\...` | `<WCECL_ROOT>\Windows` | Direct |
| `\Program Files\...` | `<WCECL_ROOT>\Program Files` | Direct |
| `\Application Data\...` | `<WCECL_ROOT>\Application Data` | Direct |
| `\Storage Card\...` | `WCECL_STORAGE_CARD` → `<launcherDir>\StorageCard` → `<WCECL_ROOT>\Storage Card` | Direct (`FILE_ATTRIBUTE_TEMPORARY` 互換付与) |
| `\Host\<Drive>\...` | ホストの `<Drive>:\...` パススルー | Direct |
| `\`（その他ルート直下） | **Upper**: `<WCECL_ROOT>` (書込可) ＋ **Lower**: `<targetExeDir>` (読取専用) | Overlay FS（`FindFirstFile` で重複排除マージ） |

> `WCECL_HOST_PATHS=1` を設定すると、API が返すパス文字列形式をホストパス表記へ切り替えることも可能です。また、`WIN32_FIND_DATA_WCECL` 構造体は `.` / `..` エントリを除外し `dwOID = 0` で統一されています。

### 4.2 Desktop 同名システム DLL との衝突回避（7 DLL）と探索ルール
Desktop Windows (`C:\Windows\SysArm32\`) には WinCE と同名のシステム DLL（`SHCore.dll`, `iphlpapi.dll`, `wininet.dll`, `shlwapi.dll`, `ole32.dll`, `oleaut32.dll`, `urlmon.dll`）が存在し、WCECL シム自身や OS コンポーネントもこれらをロードします。そのため WinCE アプリがこれらをそのまま要求すると、**Windows ローダーが同名既ロード済みの Desktop DLL に結合してしまい、序数不一致や ABI 衝突で起動不能**になります。

これを解決するため、本プロジェクトは **等長の別名シム DLL（7 種）** へのインプレース書き換えと動的リダイレクトを採用しています（[common/wce_pe_patcher.h](../common/wce_pe_patcher.h)）：
- `shcore.dll` → `wceshc.dll` / `iphlpapi.dll` → `wceiphlp.dll` / `wininet.dll` → `wceinet.dll` / `shlwapi.dll` → `wceshlw.dll` / `ole32.dll` → `wce32.dll` / `oleaut32.dll` → `wceoleau.dll` / `urlmon.dll` → `wceurl.dll`

1. **静的リンク側**: 共通トランスフォーマー `WceTransformWinCeDllPe`（[common/wce_pe_patcher.h](../common/wce_pe_patcher.h)）および EXE パッチ（`PatchWcePe32Image`）が、インポート記述子の対象 DLL 名（拡張子あり／なし両方）をバイナリの長さそのままインプレースで書き換えます。
2. **動的ロード側**: `LoadLibraryW_WCECL`, `LoadLibraryExW_WCECL`, `GetModuleHandleW_WCECL`（[winbase_wcecl.cpp](../wcecl/COREDLL/winbase_wcecl.cpp)）が上記 7 DLL への要求を対応する `wce*.dll` へ自動リダイレクトし、各シム内部からホスト側システム DLL を参照する際は `LOAD_LIBRARY_SEARCH_SYSTEM32` で明示的に `SysArm32` をロードします。
3. **WinCE DLL 探索順序と拡張子なし補完**:
   - 事前パッチ・実行時ロードとも **`発行元DLLディレクトリ → ターゲットEXEディレクトリ → --dll-dir / WCECL_DLL_PATHS → <WCECL_ROOT>\Windows`** の順で探索します。
   - `"ZLIB"` や `"COREDLL"` のように拡張子なしで記述されたインポート／ロード要求には `.dll` を自動補完します。
   - キャッシュへ退避・リネームロードされた DLL であっても、`GetModuleFileNameW` は世代ディレクトリの `_wce_dllmap.txt` と動的ロード時の逆引きマップ（`g_dynOrigPathByShadow`）から **元の WinCE パス** を復元して返します（自己リソース／設定 INI 参照が壊れないようにするため）。

### 4.3 2 層永続 DLL キャッシュと動的オーバーレイ（Issue #53）
従来の起動毎 `%TEMP%` 再生成では、同梱 WinCE DLL の解析・PE 変換・ディスク書出し・Windows Defender 等による初回スキャンが毎起動走っていました。これを解消するため、[common/wce_dll_cache.h](../common/wce_dll_cache.h)・[loader.cpp](../pelauncher/pelauncher/loader.cpp)・[wce_path.cpp](../wcecl/COREDLL/wce_path.cpp) により **不変 2 層永続キャッシュ＋プロセス専用動的オーバーレイ** を構成しています。

```text
%LOCALAPPDATA%\WCECL\dllcache\          (既定: <WCECL_ROOT の親>\dllcache, WCECL_DLL_CACHE_ROOT で上書可)
├── store\                              [Layer 1: 不変パッチ済みバイナリストア]
│   ├── v5_<hash(src)>_<size>_<mtime>_<vol^fid>\
│   │   ├── <origBase>.dll              (WceTransformWinCeDllPe 適用済みバイナリ)
│   │   └── _meta.txt                   (スキーマ版数・元パス・ファイルID・出力サイズ・直接依存一覧)
│   └── stub_<hash(stub)>_<size>_<mtime>_<vol^fid>\
│       ├── pelauncher_stub.exe         (ホストスタブの不変コピー)
│       └── _meta.txt
└── apps\                               [Layer 2: アプリ別不変世代ステージング]
    └── <appKey>\gen\<genKey>\
        ├── <origBase>.dll              (store\ からのハードリンク、失敗時は CopyFileW)
        ├── pelauncher_stub.exe         (stub store からのハードリンク)
        ├── _wce_dllmap.txt             (キャッシュ側ファイル名 -> 元ホストパスの対応表)
        └── _ready                      (世代公開完了マーカー)

%TEMP%\WCECL_dyn_<pid>_<tid>_<tick>_<seq>\   [実行時 LoadLibraryW/ExW 専用オーバーレイ]
└── <origBase>.dll (衝突時は sub_<N>\)       (store\ からハードリンク、プロセス終了時に削除)
```

主な設計不変条件：
- **単一ハンドル同定とウォームヒット最適化**: `CreateFileW` で開いた単一ハンドルの `GetFileInformationByHandle`（`size`・`mtime`・`volSerial`・`fileIndex`）と `_meta.txt` を照合し、一致時は **元の WinCE DLL 本体を読み込まず** 即キャッシュヒットします（`WCE_DLL_CACHE_SCHEMA_VERSION = 5`、対象シム追加・パッチ仕様変更のたびに自動無効化）。
- **完全原子的公開（ロック耐性・クラッシュ安全性）**: `store\` と `apps\<appKey>\gen\<genKey>\` はともに `.tmp_<pid>_<tid>_<tick>_<seq>` に全ファイルを書き出してから `MoveFileExW` でリネーム公開します。既存世代ディレクトリや実行中 DLL を上書きしないため、同一アプリの同時多重起動や強制終了後も破損しません。
- **静的パス変換の一致と 0 DLL 時のスキップ**: 静的プレパッチ（`loader.cpp`）と動的 `LoadLibraryW`（`wce_path.cpp`）は同一の `WceTransformWinCeDllPe` を共有し、バイト単位で同一の出力を生成します。また静的 WinCE DLL が 0 個のアプリ（例：`FileManCE.exe`）では世代ディレクトリ作成と `pelauncher_stub.exe` 複製自体をスキップします（3 状態 `Visiting`/`Done`/`Failed` による循環依存ガード付き）。
- **動的ロード分離とフォールバック**: 実行時の `LoadLibraryW`/`LoadLibraryExW` で追加解決される DLL は永続世代ディレクトリ `gen\<genKey>\` を変更せず、プロセス専用の `%TEMP%\WCECL_dyn_*` に `store\` からハードリンク（同名別パス衝突時は `sub_<N>\` に退避）し、`DLL_PROCESS_DETACH` で回収します。`--no-dll-cache` 指定時やストア書込エラー時は、メモリ上の `WceReadAndTransformDll` に自動フォールバックします。

| 制御手段 | 効果 |
|---|---|
| GUI `Use DLL cache` チェックボックス | 永続キャッシュ使用の有効／無効を切替（既定 ON、`WCECL_NO_DLL_CACHE=1` / `--no-dll-cache` 指定時は初期 OFF） |
| GUI `Clear DLL Cache` ボタン | 永続キャッシュの `store\` と `apps\` を即時削除 |
| `--no-dll-cache` / `WCECL_NO_DLL_CACHE=1` | 永続 `store\` / `apps\` キャッシュを使わず起動（一時ディレクトリ／メモリ変換へフォールバック） |
| `--clear-dll-cache` | 永続キャッシュの `store\` と `apps\` を削除（`pelauncher_cli.exe` / `pelauncher.exe` 単体実行可） |
| `WCECL_DLL_CACHE_ROOT` | 永続キャッシュのルートディレクトリを上書き |
| `WCECL_DLL_CACHE_DIR` / `WCECL_DLL_STORE_DIR` | ランチャーから子プロセスへステージング済みディレクトリ／ストアパスを伝播 |

### 4.4 デバイス情報・OS バージョンエミュレーション設定（Issue #57 / #62 / [wce_device_config.cpp](../wcecl/COREDLL/wce_device_config.cpp)）
`SystemParametersInfoW` の WinCE 固有デバイス識別文字列（`257`/`258`/`260`/`262`）、Idle Timeout（`251`〜`256`）、および `GetVersionExW` の報告 OS バージョン（既定 **Windows CE 6.0.0**, `dwPlatformId = 3`）は、環境変数および `wcecl.ini` によりプロセス単位・アプリ単位で柔軟に上書きできます（レジストリ設定は不使用）。

- **設定優先順位（キー単位フォールバック）**:
  1. ランタイム更新値（同一プロセス内で `SPI_SET*IDLETIMEOUT` に `uiParam > 0` が渡された場合）
  2. 環境変数（`WCECL_PLATFORM_TYPE`, `WCECL_OEM_INFO`, `WCECL_PLATFORM_NAME`, `WCECL_PLATFORM_MANUFACTURER`, `WCECL_PLATFORM_TYPE_BUFFER_UNIT`, `WCECL_BATTERY_IDLE_TIMEOUT`, `WCECL_EXTERNAL_IDLE_TIMEOUT`, `WCECL_WAKEUP_IDLE_TIMEOUT`, `WCECL_OS_MAJOR`, `WCECL_OS_MINOR`, `WCECL_OS_BUILD`, `WCECL_OS_CSD`）
  3. 明示 INI（`WCECL_CONFIG`）→ 4. アプリ側 INI（`<targetExeDir>\wcecl.ini`）→ 5. ランチャー側 INI（`<launcherDir>\wcecl.ini`）→ 6. VFS ルート INI（`<WCECL_ROOT>\wcecl.ini`）（各 INI 内は `[App:<TargetExeName>]` → `[Device]` の順。OS バージョン系キーのみ `[App]` → `[Version]` → `[Device]`）
  7. 組み込み既定値（`"PocketPC"`, `"WCECL-ARMNT"`, `"WindowsCE"`, `"WCECL"`, `PlatformTypeBufferUnit=Bytes`, Idle Timeout `0/0/0`）
- **バッファ単位と容量不足**: 既定では全 4 文字列で `uiParam` をバイト単位として扱い、容量不足時はバッファを書換えず `FALSE`（`ERROR_INSUFFICIENT_BUFFER`、`pvParam == NULL` は `ERROR_INVALID_PARAMETER`）を返します。`SPI_GETPLATFORMTYPE` に文字数（`_countof`）を渡すアプリには `PlatformTypeBufferUnit=Chars` をオプトイン指定できます。
- **Idle Timeout 仕様**: 実際のサスペンドは伴わないプロセスローカルな設定値エミュレーションであり、`SPI_SET*(0)` は WinCE 仕様に従い無視、`fWinIni`（`SPIF_UPDATEINIFILE` / `SPIF_SENDCHANGE`）も無視してホスト電源設定や INI ファイルを変更しません。
- **ローダーロック安全性 & 制約**: `wce_device_config` は `InitWcePathsOnce()`・`GetModuleFileNameW()`・`GetModuleHandleW()`・`SHGetSpecialFolderPathW()` を一切呼ばず、`pelauncher` が渡す環境変数＋`kernel32` ファイル API のみで初期化します（UTF-8 BOM 有無・UTF-16LE・最大 64 KiB 上限、同名別ディレクトリの EXE を区別する場合はアプリ側 `wcecl.ini` を使用）。

```ini
[Device]
PlatformType=PocketPC
OemInfo=WCECL-ARMNT
PlatformName=WindowsCE
PlatformManufacturer=WCECL
PlatformTypeBufferUnit=Bytes
BatteryIdleTimeout=0
ExternalIdleTimeout=0
WakeupIdleTimeout=0

[App:MyApp.exe]
PlatformType=H/PC
PlatformTypeBufferUnit=Chars
BatteryIdleTimeout=300
```

### 4.5 レジストリオーバーレイ（HKLM VirtualStore / [winreg_wcecl.cpp](../wcecl/COREDLL/winreg_wcecl.cpp)）
多くの WinCE アプリは管理者権限なしで `HKEY_LOCAL_MACHINE` (`HKLM`) へ設定を書き込みますが、Desktop Windows では通常 `ERROR_ACCESS_DENIED (5)` で拒否されます。これに対し `COREDLL.dll` は SysWOW64 の Registry Virtualization と同様の **`HKCU\Software\WCECL\VirtualStore\HKLM\<relPath>` オーバーレイ** を実装しています（[#72](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/72)）。

- **仮想ハンドルテーブル**: `SRWLOCK`（`g_regLock`）で保護された `g_regTable` により、開かれた `HKLM` サブツリーごとに `VirtualRegEntry { nativeKey, virtKey, relPath, nativeWritable }` を保持し、以降のハンドル相対操作でも仮想パスを追跡します。
- **11 個の `Reg*` エクスポートへの適用**:
  - **作成・書込 (`RegCreateKeyExW` / `RegSetValueExW`)**: ネイティブ `HKLM` への作成・書込が `ERROR_ACCESS_DENIED` 等で失敗した場合、透過的に `HKCU\Software\WCECL\VirtualStore\HKLM` 側を作成・更新し、既存のネイティブ読取ハンドルも維持します。
  - **開放・読取 (`RegOpenKeyExW` / `RegQueryValueExW`)**: VirtualStore 側を優先参照し、存在しない場合はネイティブ `HKLM` へフォールバックします。
  - **列挙・情報取得 (`RegEnumKeyExW` / `RegEnumValueW` / `RegQueryInfoKeyW`)**: VirtualStore 側を優先しつつ、大文字・小文字を区別しない重複排除マージで VirtualStore とネイティブ `HKLM` の双方を統合して返します。
  - **削除・フラッシュ・クローズ (`RegDeleteKeyW` / `RegDeleteValueW` / `RegFlushKey` / `RegCloseKey`)**: [phasef_core_wcecl.cpp](../wcecl/COREDLL/phasef_core_wcecl.cpp) の `RegFlushKey_WCECL`（`WceRegFlushKey`）を含め、保持中ハンドルのフラッシュおよびクリーンアップを一貫して扱います。
- **現行スコープと制約**: 対象は `HKEY_LOCAL_MACHINE` 配下のみであり、`HKEY_CLASSES_ROOT` や `HKEY_CURRENT_USER` はホストへそのまま通します。また、非管理者での削除は VirtualStore 側のエントリのみを削除し、ネイティブ `HKLM` にのみ存在する既存キー／値を不可視化するホワイトアウト（トゥームストーン）は現時点では未実装です。

## 5. ホスト互換ポリシーと High-DPI

### 5.1 ホストプラットフォームプロファイルと物理アーキテクチャの分離（[common/wce_host_platform.h](../common/wce_host_platform.h)）
ホスト適応は、**変更不能な物理プロセス事実**と、**上書き可能な互換ポリシー**の 2 層に厳密に分離しています。物理構造（子プロセスの PEB64 の有無など）は物理事実だけに依存し、`WCECL_HOST_PROFILE` / `WCECL_HOST_QUIRKS_*` の上書きでは変化しません。

- **物理事実 `WceProcessArchFacts`**: `kernel32!IsWow64Process2` を `GetProcAddress` で動的解決し（静的インポートしないため Windows RT 8.1 でも安全）、利用できない場合は `GetNativeSystemInfo` ＋ `IsWow64Process` にフォールバックします。結果を `SysArm32OnArm64` / `NativeArm32` / `OtherWow64` / `OtherNative` / `Unknown` に分類します。
  - `ShouldProbePeb64()` は native 非 WOW64（`NativeArm32` / `OtherNative`）では `false`、それ以外は `true`。`WceDecidePeb64Action()` は「子の物理アーキ＋PEB64 検出結果＋`--skip-peb64`」だけで `NotApplicable` / `Update` / `SkipRequested` / `WarnMissing` / `NotDetected` を決定します。
- **互換ポリシー `WceHostProfile` / `WceHostQuirkFlags`**: `RtlGetVersion` ＋ `GetProductInfo` ＋ 物理アーキ事実から `Win10/11-SysArm32` / `WinRT-8.0` / `WinRT-8.1` / `Win10-Mobile` / `Win10-IoT-ARM32` / `Win10-ARM32-Native` を判定し、`quirks` と `fixedBaseMaxLaunchAttempts` を付与します。`WCECL_HOST_PROFILE=auto|sysarm32|winrt81|winrt80|win10mobile|win10iot|win10arm32` は `id`（およびそれに由来する quirk／試行回数）のみを上書きし、`profile.arch` の物理事実は保持します。`WCECL_HOST_QUIRKS_ADD` / `WCECL_HOST_QUIRKS_CLEAR` は quirk ビットマスクを加減算します。
- **主な quirk**:
  - `WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE`: 非コヒーレントな ARMv7 / ARMv8.0 コア向け。WinCE `CacheSync(CACHE_SYNC_WRITEBACK=0x04)` でも `FlushInstructionCache` を実行し、`dmb ish` だけでは PoU まで書き戻されない dirty L1 D-cache をクリーンします（UPX の自己書き換えコード対策）。
  - `WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE`: native 32-bit の 2GB VA では ASLR が `0x00030000` 付近に配置し、固定ベース `0x00010000` の WinCE EXE と衝突しやすい。ローダーは再配置不可（`!canRelocate`）の固定ベース画像に限り `fixedBaseMaxLaunchAttempts` 回まで子プロセスを再生成して再試行します（SysArm32/Unknown は 12 回、native ARM32 の RT 8.0/8.1・Mobile・IoT・Win10 ARM32 Native は 24 回）。再配置可能な画像は 1 回で任意ベース＋リロケーションへフォールバックします。
  - `WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER` / `WCE_HOST_QUIRK_LEGACY_NT6X_API` / `WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL`: 外部 A32 イネーブラ要否、NT 6.x API 相当への縮退、OneCore Mobile/IoT の最小シェル対応。
- **ローダーロック安全**: 判定は `LoadLibrary` / レジストリ / シェル API を使わず、`InitOnceExecuteOnce` で 1 回だけキャッシュします。分類・解決関数は純粋関数として [tests/test_host_platform.cpp](../tests/test_host_platform.cpp) で単体検証されます。

### 5.2 トグル可能な High-DPI アーキテクチャ
WinCE アプリは一般に DPI 非対応で描画するため、**既定は DPI 非対応（OS のビットマップスケーリング）** とし、アプリ単位で Per-Monitor DPI を動的にオプトインできる構成にしています。

- **マニフェストの分離**:
  - [pelauncher/pelauncher/app.manifest](../pelauncher/pelauncher/app.manifest): ランチャー自身は Common Controls v6 に加え、`<dpiAware>true/pm</dpiAware>` と `<dpiAwareness>PerMonitorV2, PerMonitor, System</dpiAwareness>` を埋め込みます。
  - [pelauncher/pelauncher_stub/stub.manifest](../pelauncher/pelauncher_stub/stub.manifest): ゲストをホストするスタブは **Common Controls v6 のみ** を埋め込み、`dpiAware` / `dpiAwareness` を意図的に省略します。これによりゲストは DPI 非対応で起動し、`COREDLL` がゲスト `WinMain` 前に動的にオプトインできます。キャッシュ内のスタブ複製も同じマニフェストを継承します。
- **設定の優先順位**: 明示的な GUI「High DPI」チェックボックス／CLI `--high-dpi`・`--no-high-dpi`（`HighDpiMode = 1/0`）→ 子プロセスへ伝播する `WCECL_HIGH_DPI` 環境変数 → `wcecl.ini` の `HighDpi=1|0`（`[App:<TargetExeName>]` → `[Device]`）→ 組み込み既定 `false`。`HighDpiMode = -1`（未指定）は環境変数／INI をそのまま継承します。
- **ゲスト前の適用**: ローダーの拡張エントリトランポリンが `LoadLibraryW("COREDLL.dll")` → `GetProcAddress("WceclInitAudioSession")` → 呼出し、という順でゲストエントリ前に実行します（関数名は audio 由来だが DPI 適用も兼ねる）。`WceApplyProcessDpiAwarenessCallback` は `InitOnceExecuteOnce` で 1 回だけ動作し、`user32!SetProcessDpiAwarenessContext` の PerMonitorV2 (`-4`) → PerMonitor (`-3`) → System (`-2`) を試し、Windows 8.1 / Windows RT 8.1 では `LOAD_LIBRARY_SEARCH_SYSTEM32` でロードした `System32\shcore.dll!SetProcessDpiAwareness(2/1)`、最後に legacy `user32!SetProcessDPIAware()` へフォールバックします。`ERROR_ACCESS_DENIED` は下位 API へフォールスルーさせず、DPI 適用失敗は起動を中断しません（その後、音声セッションの初期化を続行）。

---

## 6. ビルドと静的・実機検証パイプライン

### ビルド ([Makefile](../Makefile))
`/opt/llvm-mingw`（または `LLVM_MINGW=...`）の `armv7-w64-mingw32-g++` + `python3` を用いてクロスビルドします。
- 全 18 シム DLL のリンク前に `scripts/gen_coredll_def.py --a32-veneers` が `nm` / `llvm-cxxfilt` でオブジェクトシンボルを解決し、`DATA` 以外の全エクスポートを A32 化します。通常エクスポートには **20 バイト整列 veneer**（ホット API は `__wce_a32_align_call0`、それ以外は `__wce_a32_align_call`）を、SP/LR を直接扱う特殊 API には **12 バイト直接 veneer** を生成します。
- **`-mstackrealign` は使用しません**。A32 entry veneer が ARMv4 呼出元の `SP % 8 == 4` を検出して整列ヘルパへ分岐するため、`COREDLL_CXXFLAGS` / `COMMCTRL_CXXFLAGS` / `SHIM_CXXFLAGS` は `-O2 -D_WIN32_WINNT=0x0603` 等の共通構成のみです（全ラッパーへのフレームポインタ／スピル混入を回避）。`common/wce_dll_cache.h` も `libc++` の `std::to_wstring` / `<sstream>` に依存しない実装へ統一されています。
- 出力はすべて `dist/` にまとまり（18 シム DLL + 3 ランチャー実行ファイル）、`-static` リンクによりホスト側の追加ランタイム DLL は不要です。

### 検証体制
1. **API 互換性・基準エクスポート監査**: `python3 scripts/api_audit.py --stub-candidates --strict-reference --check-report` および `--dist dist` により、全 18 シム DLL の WinCE 基準エクスポート一致（3,499/3,499 = 100.0%, `MissExp=0, MissOrd=0, OrdMis=0`）・`UNKNOWN=0`・EAT 整合（`warnings=0, errors=0`）を CI で自動検証します。
2. **EAT アライメント・シム独立性監査**: `llvm-readobj --coff-exports dist/*.dll` で全コードエクスポートの RVA `bit0 == 0`（`odd_bit0 == 0`）を確認し、Desktop 同名衝突 7 シムおよび `aygshell.dll` へホスト同名 DLL が静的混入しないことを検証します。
3. **ホスト単体テスト (`make test`)**: `tests/test_pe_image.cpp`（995 チェック：PE パッチ・7 DLL 書換え・`.wce_tr`・空 IAT・非 ARM/CLR 拒否等）、`tests/test_host_platform.cpp`（149 チェック：物理アーキ分類・PEB64 判定・プロファイル/quirk 解決）、および Python unittest（`test_a32_veneers` / `ce_diff_compare` / `api_audit` / `extract_ce_exports` 等）を実行します。
4. **実 CE 6.0 差分テスト・実機検証ハーネス**: 実 Windows CE 6.0 基準ログとの 133 ケース差分プローブ（`MISMATCH=0`、[DIFFERENTIAL_TESTING.md](DIFFERENTIAL_TESTING.md)）に加え、ARMv4 (`0x01C0`) 検証スイート群（Phase A〜I・Phase 1〜5・Issue #57/#76/#77/#84/#85/#87/#101 等）および実アプリ（Opera Mini 5, NetSurf CE, PWORD, TCPMP 等）を Windows 11 on ARM (SysArm32) 実機で検証しています。

---

## 7. 適用範囲・非対象とロードマップ

| 区分 | 内容 | 参照 |
|---|---|---|
| **対象** | ネイティブ WinCE ARMv4 (`0x01C0`) / ARMv4I (`0x01C2`) PE32 アプリケーション全般 | — |
| **対応ホスト** | Windows 10/11 on ARM64 SysArm32（WOW64）、native ARM32（Windows RT 8.1 + 外部 A32 イネーブラ、Windows 10 Mobile / IoT ARM32）。Windows RT 8.0 は NT 6.2 API 相当のベストエフォート | [common/wce_host_platform.h](../common/wce_host_platform.h) |
| **明示的対象外** | `.NET Compact Framework`（`IMAGE_COR20_HEADER` / `ILONLY`）マネージドアプリ（CLR ランタイム非搭載のため起動前に拒否）、および他アプリに波及しない単一アプリ固有の問題・欠損データ | [README.md#scope--non-goals](../README.md) |
| **長期課題（基盤完成後）** | WinCE カーネルドライバ／物理メモリ直叩きエミュレーション（`VirtualCopy`, `wavedev.dll`, `ATADisk.dll` 等） | [Issue #51](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/51) |
| **長期課題（基盤完成後）** | 未移植 WinCE 固有サブシステム／深い CE COM スタック（CEDB, DirectShow, PIM/HTMLView 等） | [Issue #52](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/52) |
