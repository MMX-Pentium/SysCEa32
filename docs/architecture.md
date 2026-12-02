# WCECL-and-PELauncher-for-ARMNT 全体設計アーキテクチャ

本ドキュメントでは、**WCECL-and-PELauncher-for-ARMNT** の全体構造、各コンポーネントの責務、主要な ABI／セマンティクス互換ブリッジ、仮想ファイルシステム（VFS）、DLL 名前空間解決、およびビルド・検証パイプラインを解説します。

PE ローディングと A32/Thumb-2 実行機構の基礎については [Windows CE PE 読み込み・ネイティブ実行の基本原理](pe_loading_principles.md) を参照してください。

---

## 1. システム全体図とコンポーネント構成

```mermaid
flowchart TD
    User["User / CLI / GUI"] --> Launcher["pelauncher.exe / pelauncher_cli.exe"]
    Launcher --> PECheck["PE Validation + R5 CLR Guard + PE32 Patcher"]
    Launcher --> PrePatch["PrePatchTargetWceImports -> Shadow DLL Cache"]
    PrePatch --> Stub["pelauncher_stub.exe (Suspended -> Target Image)"]
    Stub --> ARMNT["Windows 11 SysArm32 (ntdll + OS DLLs)"]
    ARMNT --> Shims["WCECL Native ARMNT Shims (A32 Veneers)"]
    Shims --> Core["COREDLL.dll (VEH + VFS + SoftFloat + Win32/CRT)"]
    Shims --> Subsys["commctrl / aygshell / gx / wceshc / ws2 / winsock / toolhelp"]
    ARMNT --> AppDLLs["Patched Bundled WinCE DLLs (.wce_tr DllMain)"]
    Core --> App["Target WinCE ARM Application"]
    Subsys --> App
    AppDLLs --> App
```

### ディレクトリ構成

| パス | 役割 |
|---|---|
| [pelauncher/pelauncher/](../pelauncher/pelauncher/) | RunPE コア（[loader.cpp](../pelauncher/pelauncher/loader.cpp)）、GUI フロントエンド（[ui.cpp](../pelauncher/pelauncher/ui.cpp), [pelauncher.cpp](../pelauncher/pelauncher/pelauncher.cpp)）、共通状態・ログ・PE 診断 |
| [pelauncher/pelauncher_cli/](../pelauncher/pelauncher_cli/) | CLI フロントエンド（[main.cpp](../pelauncher/pelauncher_cli/main.cpp): `--debug`, `--quiet`, `--stub`, `--dll-dir`, `--force-unmap`, `--skip-peb64`） |
| [pelauncher/pelauncher_stub/](../pelauncher/pelauncher_stub/) | `ImageBase=0x10000000` に配置される軽量ホストスタブ EXE |
| [wcecl/COREDLL/](../wcecl/COREDLL/) | WinCE 中核シム `COREDLL.dll`（VEH、ARM ソフトフロート、VFS、Win32/UCRT/GDI/音声ラッパー） |
| [wcecl/COMMCTRL/](../wcecl/COMMCTRL/) | `commctrl.dll`（`CommandBar_*`, `DSA_*`/`DPA_*`, Common Controls） |
| [wcecl/AYGSHELL/](../wcecl/AYGSHELL/) | `aygshell.dll`（Pocket PC シェル UI・メニューバー・WIC 画像デコード、`@2..@232`） |
| [wcecl/GX/](../wcecl/GX/) | `gx.dll`（GAPI 16bpp RGB565 DIBSection フレームバッファ＋キーマッピング、`@1..@12`） |
| [wcecl/SHCORE/](../wcecl/SHCORE/) | `wceshc.dll`（Desktop `SHCore.dll` との衝突を避ける WinCE `shcore.dll` `@1..@31` 専用シム） |
| [wcecl/WS2/](../wcecl/WS2/) | `ws2.dll` / `winsock.dll`（Winsock 互換ブリッジ） |
| [wcecl/TOOLHELP/](../wcecl/TOOLHELP/) | `toolhelp.dll`（プロセス／スレッド／ヒープスナップショット） |
| [scripts/](../scripts/) | [gen_coredll_def.py](../scripts/gen_coredll_def.py)（A32 veneer + `.def` 生成）、[check_wce_imports.py](../scripts/check_wce_imports.py)（静的インポート検証） |

---

## 2. ネイティブ ARMNT シム層（8 DLL）

WinCE アプリや同梱 DLL が参照する OS 標準 DLL は、実 WinCE DLL（PSL カーネルトラップに依存するため Windows 11 では動作不可）ではなく、すべて `llvm-mingw` (`armv7-w64-mingw32-g++ -shared -static`) でビルドしたネイティブ ARMNT シム DLL に置き換えて実行します。

| 出力 (`dist/`) | 実装方針と主な機能 | 序数・衝突対策 |
|---|---|---|
| `COREDLL.dll` | Win32 API、UCRT（`_wfopen`/`_wfsopen` 含む全 CRT）、ARM ソフトフロート `@2000..@2053`、VEH（A32/KData/SWP/CP15/終了 PSL）、VFS、擬似ハンドル／スレッド優先度、`waveOut*` (WASAPI+Null)、暗号/MsgQueue/StrSafe 等を実装。 | WinCE SDK / `mingw_coredll.def` 準拠の厳密な序数公開。`std::nothrow` (`@1647`) 等は `DATA` 指定。 |
| `commctrl.dll` | Desktop `ToolbarWindow32` + `SetMenu` 上に `CommandBar_*` を構築。`comctl32.dll` v5.82 互換の自己完結型 `DSA_*`/`DPA_*`（ソート・比較付き）を実装。 | `@4 CommandBar_Create` 等の確定序数と名前を公開。 |
| `aygshell.dll` | `SHCreateMenuBar` / `SHInitDialog` / `SHDoneButton` / `SHFullScreen` / `SHSipInfo` 等に加え、`SHLoadImageFile` / `SHLoadImageResource` で BMP/PNG/JPG/GIF リソースを WIC 経由デコード。 | `@2..@232` の 56 序数を実 WinCE EAT 準拠で固定。名前のみのエクスポートは `@232` 以降に配置して自動採番衝突を回避。**`ole32.dll` は動的ロード（`LOAD_LIBRARY_SEARCH_SYSTEM32`）**し同梱 CE `ole32.dll` との混線を防止。 |
| `gx.dll` | 16-bit `BI_BITFIELDS` (`RGB565`) DIBSection をフレームバッファとして確保し、`GXEndDraw` で `BitBlt` 転送。 | `@1..@12` を MS `gx.dll` 辞書順に統一し、C++ 装飾名と平文名の双方を公開。 |
| `wceshc.dll` | WinCE `shcore.dll` が持つ 31 個の `Path*` API（`@1..@31`）を実装。ファイル存在・ディレクトリ判定は `COREDLL.dll!GetFileAttributesW` 経由で VFS を通過。 | **Desktop `SysArm32\SHCore.dll` との衝突回避**（後述）。`SHCore.dll` / `shlwapi.dll` へ一切静的リンクしない独立実装。 |
| `ws2.dll` / `winsock.dll` | Desktop `ws2_32.dll` へのソケット互換ブリッジ。 | Winsock 1.1 / 2.x 双方の WinCE 序数・シンボルを提供。 |
| `toolhelp.dll` | `CreateToolhelp32Snapshot` / `Process32*` / `Thread32*` / `Heap32*` 系 API を実装。 | WinCE ToolHelp 固有 `th32MemoryUsage` 等を考慮した構造体変換。 |

---

## 3. 主要な ABI / セマンティクス互換ブリッジ

A32/Thumb-2 の呼び出し遷移（12 バイト veneer）だけでは解決しない、WinCE と Desktop ARMNT 間の ABI・意味論の差異を以下のブリッジで吸収しています。

### 3.1 ソフトウェア浮動小数点と整数除算 (`wcecl/COREDLL/arm_rt_wcecl.cpp`)
- WinCE ARMv4/ARMv4I は **soft-float AAPCS**（`float` は `r0..r3`、`double` は `r0:r1` ペア）を使用する一方、Desktop ARMNT は **VFP hard-float (`s0`/`d0`)** を使用します。
- `@2000..@2053` の ARM コンパイラヘルパ（`__adds`, `__muls`, `__divd`, `__rt_sdiv`, `__rt_sdiv64by64`, `__dtoi64` 等）を C++ 側で `uint32_t` / `uint64_t` ビット列として受け渡し、内部で `memcpy` 変換・演算して返すことで、コンパイラ属性に依存しない ABI ブリッジを実現しています。

### 3.2 構造体戻り値 ABI (`wcecl/GX/gx_dll.cpp`)
- WinCE ARM MSVC コンパイラは 4 バイト超の構造体戻り値関数に対し、隠しポインタを **`R0` で渡すだけでなく、戻り時にも同じポインタを `R0` に返す**ことを呼び出し規約として要求します。Clang ARMNT の通常の構造体値返し（`sret`）は戻り時に `R0` を破壊するため、`GXGetDisplayProperties` 呼び出し直後に NULL 逆参照が発生していました。
- `GXGetDisplayProperties_WCE(GXDisplayProperties* out)`（24 バイト）および `GXGetDefaultKeys_WCE(GXKeyList* out, int iOptions)`（96 バイト）を明示ポインタ引数＋ポインタ返却とすることで、アセンブリを書かずに WinCE ARM のバイナリ契約を完全に満たしています。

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

### 4.2 `shcore.dll` 衝突回避と DLL 探索ルール
Desktop Windows (`C:\Windows\SysArm32\`) にも `SHCore.dll` が存在し、`COREDLL.dll` 自身も `comdlg32` / `shell32` 経由で Desktop `SHCore.dll` をロードします。そのため `CEShell.DLL` などが WinCE の `shcore.dll`（`PathIsLink`, `PathIsGUID`, `PathGetArgsW` 等 `@1..@31`）を要求すると、**Windows ローダーが同名既ロード済みの Desktop `SHCore.dll` に結合してしまい起動不能**になります。

これを解決するため、本プロジェクトは **10 文字完全一致の別名シム `wceshc.dll`（拡張子なし `wceshc`）** を採用しています：
1. **静的リンク側（R4）**: EXE パッチ（`PatchWcePe32Image`）および再帰 DLL パッチ（`PatchWinCeDllFileRecursive` / `PatchWinCeDllRecursive`）が、インポート記述子の `"shcore.dll"` → `"wceshc.dll"`、`"shcore"` → `"wceshc"` をバイナリの長さそのままインプレースで書き換えます。
2. **動的ロード側**: `LoadLibraryW_WCECL`, `LoadLibraryExW_WCECL`, `GetModuleHandleW_WCECL`（[winbase_wcecl.cpp](../wcecl/COREDLL/winbase_wcecl.cpp)）が `shcore` / `shcore.dll` への要求を `wceshc.dll` へ自動リダイレクトします。
3. **WinCE DLL 探索順序と拡張子なし補完**:
   - 事前パッチ・実行時ロードとも **`発行元DLLディレクトリ → ターゲットEXEディレクトリ → --dll-dir / WCECL_DLL_PATHS → <WCECL_ROOT>\Windows`** の順で探索します。
   - `"ZLIB"` や `"COREDLL"` のように拡張子なしで記述されたインポート／ロード要求には `.dll` を自動補完します。
   - キャッシュへ退避・リネームロードされた DLL であっても、`GetModuleFileNameW` は `_wce_dllmap.txt` とロード記録から **元の WinCE パス** を復元して返します（自己リソース／設定 INI 参照が壊れないようにするため）。

---

## 5. ビルドと静的・実機検証パイプライン

### ビルド ([Makefile](../Makefile))
`/opt/llvm-mingw`（または `LLVM_MINGW=...`）の `armv7-w64-mingw32-g++` + `python3` を用いてクロスビルドします。
- 全 8 シム DLL のリンク前に `scripts/gen_coredll_def.py --a32-veneers` が `nm` / `llvm-cxxfilt` でオブジェクトシンボルを解決し、`DATA` 以外の全エクスポートに対して 12 バイト A32 veneer を生成します。
- 出力はすべて `dist/` にまとまり、`-static` リンクによりホスト側の追加ランタイム DLL は不要です。

### 検証体制
1. **EAT アライメント監査**: `llvm-readobj --coff-exports dist/*.dll` で全コードエクスポートの RVA `bit0 == 0`（`odd_bit0 == 0`）を検証し、Thumb-2 エントリの誤露出をゼロに保ちます。
2. **シム独立性監査**: `llvm-readobj --coff-imports dist/wceshc.dll` / `dist/aygshell.dll` で Desktop `SHCore.dll` や `ole32.dll` の静的混入がないことを確認します。
3. **静的 PE インポート検証**: [scripts/check_wce_imports.py](../scripts/check_wce_imports.py) を用いて WinCE EXE/DLL のヘッダ・`.pdata`・空 IAT・不足エクスポートを事前に検出します。
4. **実機検証ハーネス**: ARMv4 (`0x01C0`, `Subsystem=9`) としてコンパイルされた検証用テスト群（Phase A〜H、累計 85 テストケース）を Windows 11 on ARM (SysArm32) 実機で実行し回帰を防止しています。

---

## 6. 適用範囲・非対象とロードマップ

| 区分 | 内容 | 参照 |
|---|---|---|
| **対象** | ネイティブ WinCE ARMv4 (`0x01C0`) / ARMv4I (`0x01C2`) PE32 アプリケーション全般 | — |
| **明示的対象外** | `.NET Compact Framework`（`IMAGE_COR20_HEADER` / `ILONLY`）マネージドアプリ（CLR ランタイム非搭載のため起動前に拒否）、および他アプリに波及しない単一アプリ固有の問題・欠損データ | [README.md#scope--non-goals](../README.md) |
| **長期課題（基盤完成後）** | WinCE カーネルドライバ／物理メモリ直叩きエミュレーション（`VirtualCopy`, `wavedev.dll`, `ATADisk.dll` 等） | [Issue #51](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/51) |
| **長期課題（基盤完成後）** | 未移植 WinCE 固有サブシステム／深い CE COM スタック（CEDB, DirectShow, PIM/HTMLView 等） | [Issue #52](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/52) |
| **性能改善計画** | 変換済み WinCE DLL の 2 層永続キャッシュ（毎起動の変換 I/O と AV スキャン負荷の削減） | [Issue #53](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/53) |
