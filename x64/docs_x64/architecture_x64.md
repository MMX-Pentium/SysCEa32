# SysCEa32（WCECL x64 バックエンド）全体設計アーキテクチャ

本ドキュメントでは、**SysCEa32（WCECL x64 バックエンド / `x64/`）** のコンポーネント構造、クラシック Win32 GUI ランチャー（`SysCEa32.exe`）と CLI ランタイム（`wcecl_x64.exe`）の連携、各モジュールの責務、GUI 再入と双方向メッセージマーシャリング、GDI シャドウバッファ同期、WinCE `.pdata` SEH 例外ディスパッチ、32-bit ゲスト構造体互換、ARMNT バックエンドとの共通化方針、および自動 CI・差分検証パイプラインを解説します。

JIT 実行ループ・仮想アドレス空間・SEH / 非 NX / Slot-1・WinCE MSVC ARM ABI の基礎原理については [Windows x64 上での Windows CE ARM 実行の基本原理](execution_principles.md) を参照してください。

---

## 1. システム全体構成

```mermaid
flowchart TD
    GUI["SysCEa32.exe (gui_launcher.cpp + launcher_cmd.h: クラシック Win32 GUI ランチャー)"] -->|"CreateProcessW + Pipe + 環境変数"| CLI["wcecl_x64.exe (main.cpp: CLI / --windowed / --screen-size)"]
    CLI --> HLE["MinimalHle (プロセス・スレッド・同期・ハンドル管理)"]
    HLE --> MEM["GuestMemory (4 GiB 仮想空間 + 8 MiB ページテーブル + 非 NX 実行 + SMC 検知)"]
    HLE --> HEAP["GuestHeap (32-bit サブページヒープ) + GuestDpa/Dsa (20B ABI)"]
    HLE --> LDR["GuestLoader (PE32 ローダ + .pdata 検索 + 18 仮想 DLL / 3,556 エクスポート)"]
    HLE --> CPU["GuestCpu (Dynarmic A32 v4T + SWP Atomic + Coproc Fallback + KData + PSL)"]
    CPU <-->|"UndefinedInstruction / MemoryFault / RaiseException"| SEH["wce_seh_dispatch (ARM32/Thumb 仮想アンワインド + SCOPE_TABLE)"]

    LDR --> MOD_CORE["COREDLL モジュール群 (hle_system / hle_fs_reg / hle_str_crt / hle_coredll_*)"]
    LDR --> MOD_WND["hle_window.cpp (WceHostWndProc 再入 / ActiveMessageFrame / コモンコントロール転送)"]
    LDR --> MOD_GDI["hle_gdi.cpp (DibShadow 双方向同期 / 2bpp DIB / CE パレット)"]
    LDR --> MOD_DLL["17 非 COREDLL 仮想 DLL モジュール群 (commctrl / aygshell / gx / ws2 / wininet / ole / shlwapi 等)"]

    MOD_WND <-->|"ロックフリー再入 (CallGuest)"| CPU
    MOD_WND --> WIN64["Windows x64 Native API (KERNEL32 / USER32 / GDI32 / COMCTL32 / COMDLG32 / ADVAPI32 / WINMM / WS2_32 等)"]
    MOD_GDI --> WIN64
    MOD_CORE --> WIN64
    MOD_DLL --> WIN64
```

### ディレクトリ・ソース構成（`x64/`）

| パス | 責務 |
|---|---|
| [x64/CMakeLists.txt](../CMakeLists.txt) | 独立 CMake (`project(SysCEa32)`) + Ninja + MSVC ビルド定義、Boost / Dynarmic FetchContent、`x64_exports_table.h` 自動生成、`SysCEa32.exe`・`wcecl_x64.exe`・全 38 CTest 定義 |
| [x64/cmake/FetchBoost.cmake](../cmake/FetchBoost.cmake) | Dynarmic 用ヘッダオンリー Boost 1.87.0 の自動取得（ローカルキャッシュ優先） |
| [x64/patches/dynarmic_swp_atomic.patch](../patches/dynarmic_swp_atomic.patch) | `SWP`/`SWPB` を `InterpretThisInstruction()` へルーティングする冪等パッチ |
| [x64/src/gui_launcher.cpp](../src/gui_launcher.cpp), [launcher_cmd.h](../src/launcher_cmd.h) | クラシック Win32 API GUI ランチャー **`SysCEa32.exe`**（対象 `.exe` 指定・Drag & Drop・チェックボックスによる各種オプション切替・コマンドプレビュー・非同期パイプによるリアルタイムログ表示） |
| [x64/src/main.cpp](../src/main.cpp) | CLI ランタイム **`wcecl_x64.exe`** のエントリポイント（`--verbose`, `--trace-unimpl`, `--windowed`, `--no-windowed`, `--screen-size WxH`, `--high-dpi`, `--no-high-dpi`） |
| [x64/src/guest_memory.h](../src/guest_memory.h), [.cpp](../src/guest_memory.cpp) | 4 GiB 仮想予約空間、8 MiB ページテーブル、領域管理、`TryReadCode32`（厳格）と `TryReadWinCeCode32`（非 NX 実行）、`AtomicSwap32`/`8`、全 JIT 横断の `InvalidateCodeRange` |
| [x64/src/guest_cpu.h](../src/guest_cpu.h), [.cpp](../src/guest_cpu.cpp) | Dynarmic A32 (`ArchVersion::v4T`) ラッパー、非再入 `RunUntilStop`/`CallGuest`、`SWP` インタープリタ、`FallbackCoprocessor`（CP15 MIDR + 未対応コプロセッサ例外化）、CP0/CP1 精密 UDF トラップ、スレッド別 `KDataStruct`、PSL トラップ |
| [x64/src/wce_seh_dispatch.h](../src/wce_seh_dispatch.h), [.cpp](../src/wce_seh_dispatch.cpp) | WinCE ARM32/Thumb `.pdata` 仮想スタックアンワインド、`SCOPE_TABLE` 評価、`EXCEPTION_POINTERS`/`CONTEXT` マーシャリング、ゲストフィルタ・`__finally` 実行、`RaiseException` 連携 |
| [x64/src/guest_loader.h](../src/guest_loader.h), [.cpp](../src/guest_loader.cpp) | 未改変 WinCE PE32 ローダ（`pelauncher/pe_image.cpp` 再利用）、再帰 DLL ロード、フォワーダ解決、`.pdata` 検索 (`LookupRuntimeFunction`)、18 仮想 DLL と 8B SVC スタブ発行、オプトイン `WCECL_TRACE_CALLS=1` 診断 |
| [x64/src/abi_marshal.h](../src/abi_marshal.h) | C++20 テンプレートによる 4 バイトフラットスロット WinCE MSVC ARM 自動マーシャラ (`BindApi`) |
| [x64/src/guest_heap.h](../src/guest_heap.h), [.cpp](../src/guest_heap.cpp) | 32-bit ゲスト空間内のサブページヒープ（`LocalAlloc`/`HeapAlloc`/`malloc` 等の基盤、隣接空きブロック統合・安全な拡張） |
| [x64/src/guest_dpa_dsa.h](../src/guest_dpa_dsa.h), [.cpp](../src/guest_dpa_dsa.cpp) | WinCE `<commctrl.h>` インラインマクロ互換の 20 バイト 32-bit `GuestDpaHeader` / `GuestDsaHeader` 実装 |
| [x64/src/guest_rsrc.h](../src/guest_rsrc.h), [.cpp](../src/guest_rsrc.cpp) | ゲスト PE32 `.rsrc` セクション直接パーサ（`LoadStringW`, `LoadBitmapW`, `LoadMenuW`, `FindResourceW` 等） |
| [x64/src/minimal_hle.h](../src/minimal_hle.h), [.cpp](../src/minimal_hle.cpp) | プロセス／スレッドライフサイクル、`VirtualAlloc`/`Protect`/`Query`/`Free`、TLS、20B `CRITICAL_SECTION`・Event・Mutex・Semaphore 同期、全 CPU スレッドへの SEH フォールトハンドラ登録 |
| [x64/src/hle_gui_state.h](../src/hle_gui_state.h), [hle_window.cpp](../src/hle_window.cpp) | GUI 状態管理、`WithGuiContext`、`ActiveMessageFrame`、`WceHostWndProc`/`DlgProc`/`TimerProc`、`ResolveControlKind` によるコモンコントロール 32↔64-bit 転送、サブクラス／スーパークラス保護、Slot-1 コードアドレス正規化、WinCE 上位 `WS_EX_*` フィルタ |
| [x64/src/hle_gdi.cpp](../src/hle_gdi.cpp), [hle_arm_rt.cpp](../src/hle_arm_rt.cpp) | GDI HLE（`DibShadow` 双方向同期、2bpp DIB、CE 256 色パレット）、ARM ランタイム浮動小数点／除算ヘルパ |
| `x64/src/hle_system.cpp`, `hle_fs_reg.cpp`, `hle_str_crt.cpp`, `hle_coredll_*.cpp` (7 モジュール) | `COREDLL.dll` 全現役 1,295 エクスポート（OS Ver / SPI / VFS / `HKLM` VirtualStore / CRT / カーネル / シェル・DPA / UI・GDI / StrSafe / 暗号・メディア / 通信・NLS・ネット） |
| `x64/src/hle_shell_ctl.cpp`, `hle_commctrl_ext.cpp`, `hle_media_gx.cpp`, `hle_net_sys_ext.cpp`, `hle_shlwapi.cpp`, `hle_shcore_cell.cpp`, `hle_iphlp_url.cpp`, `hle_wininet.cpp`, `hle_ceshell_net_ext.cpp`, `hle_ole_com.cpp`, `hle_aygshell_ext.cpp` | 非 COREDLL 17 仮想 DLL 全 1,657 エクスポート（`commctrl`, `commdlg`, `aygshell`, `ceshell`, `doclist`, `gx`, `shcore`, `shlwapi`, `cellcore`, `toolhelp`, `ws2`, `winsock`, `iphlpapi`, `wininet`, `urlmon`, `ole32`, `oleaut32`） |

---

## 2. クラシック Win32 GUI ランチャー（`SysCEa32.exe`）設計

`SysCEa32.exe`（[x64/src/gui_launcher.cpp](../src/gui_launcher.cpp) / [x64/src/launcher_cmd.h](../src/launcher_cmd.h)）は外部フレームワークを一切使わない純粋なクラシック Win32 API フォームとして構築されています。

- **プロセス分離設計**: GUI ランチャー自身に Dynarmic JIT を組み込まず、同一ディレクトリの `wcecl_x64.exe` を `CreateProcessW(..., CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, ...)` で子プロセス起動します。これによりゲストアプリの異常終了やクラッシュがランチャー UI に波及せず、何度でも別アプリを連続起動できます。
- **オプション管理と検証（`launcher_cmd.h`）**:
  - ウィンドウモード（`--windowed` / `--no-windowed` は相互排他チェック）、仮想画面サイズ（`WceParseScreenSizeStringW` でプリセット・`<W>x<H>` を事前検証）、診断フラグ（`--verbose` / `--trace-unimpl`）を Win32 ルールで厳密クォートしたコマンドラインに組み立てます。
  - 環境変数ベースの設定（`WCECL_HIGH_DPI`, `WCECL_TRACE_CALLS`, `WCECL_TRACE_UNIMPL`, `WCECL_PLATFORM_TYPE`）は親プロセス環境を壊さずに子プロセス専用の UTF-16 環境ブロックへマージして渡します。
- **非同期ログストリーミング**: `Keep launcher open after launch` 有効時は匿名パイプ経由で `stdout` / `stderr` をバックグラウンドスレッドが読み取り、`WM_APP_LOG` / `WM_APP_EXITED` で UI スレッドの等幅 `EDIT` コントロールへ非ブロッキング追記します。無効時はパイプを結ばず独立プロセスとして起動し、ランチャー自身を閉じます。

---

## 3. GUI / WndProc ロックフリー再入と双方向メッセージマーシャリング

Win32 GUI アプリケーションでは、ゲストが `CreateWindowExW` / `SendMessageW` / `DispatchMessageW` / `DialogBoxIndirectParamW` / `GetOpenFileNameW` 等を呼んだ**内部から同期的に**ホスト USER32 が `WndProc` / `DlgProc` / `TimerProc` を呼び戻します。さらにその `WndProc` 内部から別の `SendMessageW` が多段ネストしたり、別スレッドから `SendMessageW` が飛び込んだりします。

### 3.1 デッドロック防止の絶対規約（ロックフリー再入）

`hle_window.cpp` では以下の規約を厳守しています：
- **`gui_mutex` / `gdi_mutex` / `mutex_` 等の内部ロックを保持したまま、`GuestCpu::CallGuest()` または再入可能なホスト USER32 API を一切呼び出さない。**
- ウィンドウ情報（`WindowInfo`）やクラス情報（`Class`）は短いロック区間で値コピーしてからロックを解放し、その後にホスト USER32 API や `CallGuest()` を実行します。

### 3.2 スレッドローカル `ThreadGuiContext`・`ActiveMessageFrame`・コモンコントロール転送

- `MinimalHle::RunThread()` がスレッド起動時に `ThreadGuiContext`（`thread_local` ポインタに `GuiState&` と `GuestCpu&` を紐付け）を設定し、さらに `WithGuiContext` により `hle_window.cpp` / `hle_shell_ctl.cpp` 経由の呼び出しでもコンテキスト欠落を防ぎます。
- ホストから `WceHostWndProc` 等へメッセージが到達すると、スタック上に RAII オブジェクト **`ActiveMessageFrame`** を積み、64-bit ポインタを含む構造体・文字列を 32-bit ゲスト形式へ変換して `CallGuest` へ渡します。
- 対象メッセージ：`WM_NCCREATE`, `WM_CREATE`, `WM_SETTEXT`, `WM_GETTEXT`, `LB_ADDSTRING`/`LB_INSERTSTRING`/`LB_GETTEXT`/`LB_GETITEMRECT`, `CB_ADDSTRING`/`CB_INSERTSTRING`/`CB_GETLBTEXT`/`CB_GETDROPPEDCONTROLRECT`, `EM_GETSEL`/`EM_GETRECT`/`EM_SETRECT`/`EM_SETRECTNP`, `WM_GETMINMAXINFO`, `WM_NOTIFY`, `WM_WINDOWPOSCHANGING`, `WM_WINDOWPOSCHANGED`, `WM_NCCALCSIZE`。
- **サブクラス／スーパークラスされたコモンコントロールの安全な転送**:
  - `ResolveControlKind()` がクラス名・エイリアス（`menu_worker`, `WceCommandBar`）・ネイティブ `COMCTL32` の `WNDPROC` テーブルを `proc` と `GuiState::windows[hwnd].previous` の両方と照合し、`ListView` / `TreeView` / `Toolbar` / `StatusBar` / `Tab` / `Header` / `Rebar` / `PropertySheet` (`#32770` + `PSM_*`) / `DateTimePick` (`DTM_*`) / `MonthCal` (`MCM_*`) / `UpDown` (`UDM_*`) / `Tooltips` (`TTM_*`) / `ComboBoxEx` (`CBEM_*`) / `Trackbar` (`TBM_*`) / `Progress` (`PBM_*`) を 32↔64-bit 変換します。
  - `Forward()` の `ActiveMessageFrame` 短絡はホスト由来ポインタまたは `m < WM_USER` に限定し、ゲストがサブクラス化コントロールへ送った 32-bit ポインタが生のまま 64-bit `COMCTL32.DLL` へ渡ってクラッシュすることを防ぎます。
  - WinCE 固有の Unicode `TB_ADDBUTTONS` (`0x0414`) / `TB_INSERTBUTTON` (`0x0415`) は UTF-16 文字列として読み取り、デスクトップの `TB_ADDBUTTONSW` / `TB_INSERTBUTTONW` へ変換します。
- **WinCE 固有のウィンドウ互換補完**:
  - `CreateWindowExW` / `DialogBoxIndirectParamW` で WinCE 専用の上位 `WS_EX_*` ビット（`0xF4000000u`）を除去。
  - `DefWindowProcW(WM_NCCREATE)` での未初期化ゲスト `HWND` 補完、`RegisterClassW` のカーソル／アイコン不正時フォールバック、`Invoke()` での WinCE Slot-1 (`0x02000000`) → Slot-0 コードアドレス正規化を実施。

### 3.3 32-bit ↔ 64-bit Win32 ハンドル互換

Windows x64 の公式 32-bit 相互運用仕様により、`HWND` / `HDC` / `HBITMAP` / `HBRUSH` / `HPEN` / `HFONT` / `HRGN` / `HPALETTE` / `HMENU` / `HICON` / `HCURSOR` などの USER32 / GDI32 ハンドルは下位 32-bit に収まる符号拡張値として扱えます。

- ホスト → ゲスト: `static_cast<uint32_t>(reinterpret_cast<uintptr_t>(h))`
- ゲスト → ホスト: `reinterpret_cast<T>(static_cast<intptr_t>(static_cast<int32_t>(h)))`
- `MAKEINTRESOURCEW`: 上位 16-bit が 0（`va < 0x10000u`）のときは符号拡張せず無符号 16-bit リソース ID として扱う。

---

## 4. GDI `CreateDIBSection` シャドウ同期と CE 描画互換

ホスト Windows x64 の `::CreateDIBSection` が返すピクセルバッファ `void* bits` は 64-bit アドレス空間の高位に確保されるため、32-bit ARM ゲストコードから直接ポインタ参照できません。

これを解決するため、`hle_gdi.cpp` は **ゲストシャドウバッファ双方向同期（`DibShadow`）** を実装しています：

1. **`CreateDIBSection` 時**: ホストで DIBSection を生成した上で、32-bit ゲスト空間に同サイズのシャドウバッファ `va` を確保し、`*ppvBits = va` としてゲストへ返却します。`GetObjectW(hbmp, ...)` も `BITMAP::bmBits`（オフセット `+20`）に 32-bit ゲスト VA を返します。
2. **描画前後同期 (`Drawing` RAII)**:
   - 描画 API（`BitBlt`, `StretchBlt`, `TransparentBlt`, `FillRect`, `SetPixel`, `DrawTextW`, `ExtTextOutW`, `SelectObject` 等）の**実行前**に、関連する転送元／転送先 DC に選択中の DIB シャドウを **ゲスト → ホスト** へ同期（`SyncDcToHost`）します。
   - 描画 API の**実行後**に `GdiFlush()` を呼んでホスト GDI 描画を確定させ、結果を **ホスト → ゲスト** へ書き戻します（`SyncDcToGuest`）。`GetPixel` 実行前にも `SyncDcToHost` を行います。
3. **解放 (`DeleteObject`)**: 対象 `HBITMAP` の解放時に `shadows` テーブルから除去し、対応するゲストシャドウバッファも確実に解放します。
4. **WinCE 固有 GDI 互換**:
   - **2bpp DIB エミュレーション**: Desktop Windows は 2bpp DIB をサポートしないため、ホスト側では 8bpp サーフェス（4 色パレット）として保持し、同期時に WinCE 仕様（1 バイト 4 ピクセル・上位ビット優先）のパック／アンパック変換を行います。
   - **`DIB_PAL_COLORS` と CE システムパレット**: `biClrUsed == 0` の 8bpp はヘッダのみ渡す WinCE アプリ互換のため 256 色 CE システムパレット（または選択済み `HPALETTE`）を直接展開し、`biClrUsed > 0`（および `< 8bpp`）時は後続の `WORD` インデックス表を解決します。
   - **既定ストレッチモード & `BITSPIXEL` 上限**: `GetDC` / `BeginPaint` / `CreateCompatibleDC` で既定 `COLORONCOLOR` を設定し、`GetDeviceCaps(..., BITSPIXEL)` は WinCE 互換のため 24 以下にクランプします（`NULL` DC は Desktop 仕様通り 0 を維持）。

---

## 5. 32-bit ゲストデータ構造・同期・VFS・ウィンドウモード

- **32-bit インラインマクロ互換 DPA/DSA (`guest_dpa_dsa.{h,cpp}`)**: WinCE の `<commctrl.h>` マクロ（`DPA_GetPtrCount`, `DPA_GetPtrPtr`, `DPA_FastGetPtr`, `DSA_GetItemCount`）は返された `HDPA`/`HDSA` ポインタの先頭 `+0x00`（`count`）と `+0x04`（`items_va`/`data_va`）を直接読みます。ヘッダ（厳密 20 バイト、`static_assert` 検証済み）と配列本体の両方を `GuestHeap` 上に確保し、`COREDLL.dll` と `commctrl.dll` の両方に登録することでマクロ互換性を保証しています。
- **20 バイト WinCE `CRITICAL_SECTION`**: WinCE の `CRITICAL_SECTION` は 20 バイト（ホスト 64-bit は 40 バイト）のため、ゲストアドレスをキーにホスト `CRITICAL_SECTION` へ写像し、`EnterCriticalSection` / `TryEnterCriticalSection` は内部ミューテックス解放後に待機します。
- **TLS 予約スロットと `SetLastError`**: WinCE CRT 予約スロット `0..3` を事前確保し、`TlsGetValue` は成功時に `SetLastError(0)` を実行して実 CE 6.0 仕様と一致させています。
- **レジストリ `HKLM` VirtualStore**: `HKEY_LOCAL_MACHINE` への書き込みで `ERROR_ACCESS_DENIED` が発生した場合、`HKCU\Software\WCECL\VirtualStore\HKLM` へ自動フォールバックし、読み取り・列挙時は VirtualStore 優先でネイティブ `HKLM` とマージします。
- **ウィンドウ化・仮想画面サイズ・高 DPI (`common/wce_window_mode.h` / `wce_ini_config.h` 共有)**: `--windowed` / `--no-windowed` / `--screen-size WxH`（`qvga`, `wvga` 等のプリセット対応）・`--high-dpi` / `--no-high-dpi` および `WCECL_FORCE_WINDOWED` / `WCECL_SCREEN_SIZE` / `WCECL_HIGH_DPI` / `wcecl.ini` を ARMNT 版と同一優先順位で解釈します。`HighDpi=1` 有効時はゲスト起動前に `SetProcessDpiAwarenessContext(PerMonitorV2)`（順次フォールバックあり）を適用します。`--screen-size` 未指定時はホスト実解像度を返し、指定時のみ `GetSystemMetrics` / `GetDeviceCaps` / `SPI_GETWORKAREA` / `SHSipInfo` を仮想解像度へ切り替えます。

---

## 6. ARMNT バックエンドとの共通化境界

過剰な抽象化（`IGuestBackend` のような仮想インターフェース乱立）による性能低下・保守性悪化を避けるため、以下の方針でコード共有境界を明確に分離しています：

- **`common/` で共有するもの**: 定数テーブル（CE パレット、OS バージョン既定値）、純粋変換アルゴリズム（DIB 2bpp/パレット変換、ARM soft-float 演算、GAPI 変換、`.pdata` 解析）、設定／VFS パス解決規則（`wce_window_mode.h`, `wcecl.ini`）、32/64-bit 共通のホスト OS 処理。
- **各バックエンドで分離維持するもの**: ARMNT 固有の RunPE 注入・A32 veneer・VEH/SEH 機械語ブリッジと、SysCEa32 (x64) 固有の `SysCEa32.exe` ランチャー / `GuestMemory` / `GuestCpu` / `GuestLoader` / `wce_seh_dispatch` / `abi_marshal.h` / `ActiveMessageFrame` / `DibShadow`。

---

## 7. テストおよび GitHub Actions CI パイプライン

[.github/workflows/x64-ci.yml](../../.github/workflows/x64-ci.yml) が毎プッシュ・毎 PR で以下の 2 段階検証を自動実行します：

1. **`build-ce-diff-probe` (`ubuntu-latest`)**:
   - `x64/tests/test_gen_x64_exports.py`（18 仮想 DLL / 3,556 エクスポート生成検証）
   - ARMNT 全ターゲットビルド（`make -j4`）・回帰テスト（`make test`）・`api_audit.py --stub-candidates --strict-reference --check-report`
   - 実 WinCE ARMv4 (`Machine=0x01C0`) 差分プローブ `ce_diff_probe.exe` + `ce_diff_helper.dll` を `llvm-mingw` でビルドしアーティファクト化
2. **`build-and-test-x64` (`windows-latest`)**:
   - MSVC x64 + Ninja で `SysCEa32.exe`・`wcecl_x64.exe` および全テストを `/W4`（警告 0）でビルド
   - 全 38 CTest スイート（コア・SEH・実アプリ回帰 `app_compat_fixes`・ランチャーコマンド構築 `launcher_cmd`・全 18 DLL HLE 単体テスト・`m1_guest_e2e`・`gen_x64_exports` 等）を実行
   - 上記ジョブで生成した実 WinCE ARMv4 `ce_diff_probe.exe` を `wcecl_x64.exe` 上で実行し、全 12 グループ（133 ケース）を実 CE 6.0 ベースライン（`tests/ce_diff/baselines/navi_ce6.jsonl`）＋ [compatibility/diff_allowlist.json](../../compatibility/diff_allowlist.json) と自動比較（`MISMATCH=0, MISSING=0, EXTRA=0` をゲート条件）
