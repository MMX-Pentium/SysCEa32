# WCECL x64 バックエンド 全体設計アーキテクチャ

本ドキュメントでは、**WCECL x64 バックエンド（`x64/`）** のコンポーネント構造、各モジュールの責務、GUI 再入と双方向メッセージマーシャリング、GDI シャドウバッファ同期、32-bit ゲスト構造体互換、ARMNT バックエンドとの共通化方針、および自動 CI・差分検証パイプラインを解説します。

JIT 実行ループ・仮想アドレス空間・WinCE MSVC ARM ABI の基礎原理については [Windows x64 上での Windows CE ARM 実行の基本原理](execution_principles.md) を参照してください。

---

## 1. システム全体構成

```mermaid
flowchart TD
    CLI["wcecl_x64.exe (main.cpp: CLI / --windowed / --screen-size)"] --> HLE["MinimalHle (プロセス・スレッド・同期・ハンドル管理)"]
    HLE --> MEM["GuestMemory (4 GiB 仮想空間 + 8 MiB ページテーブル + SMC 検知)"]
    HLE --> HEAP["GuestHeap (32-bit サブページヒープ) + GuestDpa/Dsa (20B ABI)"]
    HLE --> LDR["GuestLoader (PE32 ローダ + 18 仮想 DLL / 3,556 エクスポート)"]
    HLE --> CPU["GuestCpu (Dynarmic A32 v4T + SWP Atomic + KData + PSL)"]

    LDR --> MOD_SYS["hle_system.cpp (OS Ver / SPI / リソース / 文字列 / 時刻)"]
    LDR --> MOD_FS["hle_fs_reg.cpp (VFS / 560B FIND_DATA / FileMapping / HKLM VirtualStore)"]
    LDR --> MOD_CRT["hle_str_crt.cpp (CRT / 4B-slot 書式出力)"]
    LDR --> MOD_WND["hle_window.cpp (WceHostWndProc 再入 / ActiveMessageFrame / ダイアログ / メニュー)"]
    LDR --> MOD_GDI["hle_gdi.cpp (DibShadow 双方向同期 / 2bpp DIB / CE パレット)"]
    LDR --> MOD_CTL["hle_shell_ctl.cpp (commctrl / commdlg / aygshell / ceshell / DPA-DSA)"]

    MOD_WND <-->|"ロックフリー再入 (CallGuest)"| CPU
    MOD_WND --> WIN64["Windows x64 Native API (KERNEL32 / USER32 / GDI32 / COMCTL32 / COMDLG32 / ADVAPI32)"]
    MOD_GDI --> WIN64
    MOD_FS --> WIN64
    MOD_CTL --> WIN64
```

### ディレクトリ・ソース構成（`x64/`）

| パス | 責務 |
|---|---|
| [x64/CMakeLists.txt](../CMakeLists.txt) | 独立 CMake + Ninja + MSVC ビルド定義、Boost / Dynarmic FetchContent、`virtual_exports.generated.h` 自動生成、全 CTest 定義 |
| [x64/cmake/FetchBoost.cmake](../cmake/FetchBoost.cmake) | Dynarmic 用ヘッダオンリー Boost 1.87.0 の自動取得（ローカルキャッシュ優先） |
| [x64/patches/dynarmic_swp_atomic.patch](../patches/dynarmic_swp_atomic.patch) | `SWP`/`SWPB` を `InterpretThisInstruction()` へルーティングする冪等パッチ |
| [x64/src/guest_memory.h](../src/guest_memory.h), [.cpp](../src/guest_memory.cpp) | 4 GiB 仮想予約空間、8 MiB ページテーブル、領域管理（`Reserve`/`Commit`/`Decommit`/`Release`/`Protect`/`Query`）、`AtomicSwap32`/`8`、全 JIT 横断の `InvalidateCodeRange` |
| [x64/src/guest_cpu.h](../src/guest_cpu.h), [.cpp](../src/guest_cpu.cpp) | Dynarmic A32 (`ArchVersion::v4T`) ラッパー、非再入 `RunUntilStop`/`CallGuest`、`SWP` インタープリタフォールバック、スレッド別 `KDataStruct`、PSL トラップ (`0xF000FE50`/`FEE0`/`FE98`/`F7F8`) |
| [x64/src/guest_loader.h](../src/guest_loader.h), [.cpp](../src/guest_loader.cpp) | 未改変 WinCE PE32 ローダ（`pelauncher/pe_image.cpp` の解析部を再利用）、再帰 DLL ロード、フォワーダ解決、18 仮想 DLL と 8B SVC スタブ発行 |
| [x64/src/abi_marshal.h](../src/abi_marshal.h) | C++20 テンプレートによる 4 バイトフラットスロット WinCE MSVC ARM 自動マーシャラ (`BindApi`) |
| [x64/src/guest_heap.h](../src/guest_heap.h), [.cpp](../src/guest_heap.cpp) | 32-bit ゲスト空間内のサブページヒープ（`LocalAlloc`/`HeapAlloc`/`malloc` 等の基盤、隣接空きブロック統合・安全な拡張） |
| [x64/src/guest_dpa_dsa.h](../src/guest_dpa_dsa.h), [.cpp](../src/guest_dpa_dsa.cpp) | WinCE `<commctrl.h>` インラインマクロ互換の 20 バイト 32-bit `GuestDpaHeader` / `GuestDsaHeader` 実装 |
| [x64/src/guest_rsrc.h](../src/guest_rsrc.h), [.cpp](../src/guest_rsrc.cpp) | ゲスト PE32 `.rsrc` セクション直接パーサ（`LoadStringW`, `LoadBitmapW`, `LoadMenuW`, `FindResourceW` 等） |
| [x64/src/minimal_hle.h](../src/minimal_hle.h), [.cpp](../src/minimal_hle.cpp) | プロセス／スレッドライフサイクル、`VirtualAlloc`/`Protect`/`Query`/`Free`、TLS（スロット 0..3 予約 + `TlsGetValue` 仕様準拠）、20B `CRITICAL_SECTION`・Event・Mutex・Semaphore 同期 |
| [x64/src/hle_gui_state.h](../src/hle_gui_state.h), [hle_window.cpp](../src/hle_window.cpp) | GUI 状態管理、`WithGuiContext`、`ActiveMessageFrame`、`WceHostWndProc` / `WceHostDlgProc` / `WceHostTimerProc`、サブクラス化、ダイアログ、メニュー、ウィンドウモード |
| [x64/src/hle_gdi.cpp](../src/hle_gdi.cpp), [ce_palette.h](../src/ce_palette.h) | GDI HLE、`CreateDIBSection` ゲストシャドウバッファ双方向同期、2bpp DIB エミュレーション、CE 256 色システムパレット |
| [x64/src/hle_shell_ctl.cpp](../src/hle_shell_ctl.cpp) | `commctrl.dll` / `commdlg.dll` / `aygshell.dll` / `ceshell.dll` および `COREDLL.dll` DPA/DSA・ファイルダイアログ・シェル基本 API |
| [x64/src/hle_fs_reg.cpp](../src/hle_fs_reg.cpp) | VFS、560 バイト `WIN32_FIND_DATA_WCE`、FileMapping、`HKLM` VirtualStore（`HKCU\Software\WCECL\VirtualStore\HKLM`）フォールバック＆マージ列挙 |
| [x64/src/hle_system.cpp](../src/hle_system.cpp), [hle_str_crt.cpp](../src/hle_str_crt.cpp) | OS バージョン（既定 CE 6.0.0）、時刻、システム情報、文字列、4 バイトスロット可変長書式フォーマット（`wsprintfW`, `swprintf` 等） |
| [x64/src/main.cpp](../src/main.cpp) | CLI エントリポイント（`--verbose`, `--windowed`, `--no-windowed`, `--screen-size WxH`） |

---

## 2. GUI / WndProc ロックフリー再入と双方向メッセージマーシャリング

Win32 GUI アプリケーションでは、ゲストが `CreateWindowExW` / `SendMessageW` / `DispatchMessageW` / `DialogBoxIndirectParamW` / `GetOpenFileNameW` 等を呼んだ**内部から同期的に**ホスト USER32 が `WndProc` / `DlgProc` / `TimerProc` を呼び戻します。さらにその `WndProc` 内部から別の `SendMessageW` が多段ネストしたり、別スレッドから `SendMessageW` が飛び込んだりします。

### 2.1 デッドロック防止の絶対規約（ロックフリー再入）

`hle_window.cpp` では以下の規約を厳守しています：
- **`gui_mutex` / `gdi_mutex` / `mutex_` 等の内部ロックを保持したまま、`GuestCpu::CallGuest()` または再入可能なホスト USER32 API を一切呼び出さない。**
- ウィンドウ情報（`WindowInfo`）やクラス情報（`Class`）は短いロック区間で値コピーしてからロックを解放し、その後にホスト USER32 API や `CallGuest()` を実行します。

### 2.2 スレッドローカル `ThreadGuiContext` と `ActiveMessageFrame`

- `MinimalHle::RunThread()` がスレッド起動時に `ThreadGuiContext`（`thread_local` ポインタに `GuiState&` と `GuestCpu&` を紐付け）を設定し、さらに `WithGuiContext` により `hle_window.cpp` / `hle_shell_ctl.cpp` 経由の呼び出しでもコンテキスト欠落を防ぎます。
- ホストから `WceHostWndProc` 等へメッセージが到達すると、スタック上に RAII オブジェクト **`ActiveMessageFrame`** を積み（スレッドローカルのリンクリストで多段ネストに対応）、64-bit ポインタを含む構造体・文字列を 32-bit ゲスト形式へ変換して `CallGuest` へ渡します。
- ゲスト側が `DefWindowProcW` やサブクラス元の `CallWindowProcW` へ同じメッセージを転送した際、`Forward()` はアクティブフレームスタックを照合し、**ゲスト側の変更を元のホスト構造体へ書き戻してからネイティブ USER32 へ渡し、戻り後に再びゲスト側へ同期**します。
- 対象メッセージ：`WM_NCCREATE`, `WM_CREATE`, `WM_SETTEXT`, `WM_GETTEXT`, `LB_ADDSTRING`/`LB_INSERTSTRING`/`LB_GETTEXT`, `CB_ADDSTRING`/`CB_INSERTSTRING`/`CB_GETLBTEXT`, `EM_GETSEL`, `WM_GETMINMAXINFO`, `WM_NOTIFY`, `WM_WINDOWPOSCHANGING`, `WM_WINDOWPOSCHANGED`, `WM_NCCALCSIZE`。
- **サブクラス化 (`SetWindowLongW(GWL_WNDPROC)`)**: システムコントロール（`EDIT` 等）をゲストがサブクラス化する際、元の 64-bit ホスト `WNDPROC` に対する 32-bit 逆引き SVC サンク（`GuiState::Thunk`）を動的発行して返却します。ゲストが `CallWindowProcW(old_proc, ...)` を呼ぶと対応するネイティブ `WNDPROC` へ正確に転送されます。
- **ダイアログテンプレート内のカスタムゲストクラス子コントロール**: `DialogBoxIndirectParamW` 実行中に USER32 がテンプレートから直接生成するカスタム子ウィンドウは、`Dispatch()` が `GetClassLongPtrW(h, GCW_ATOM)` から `g.classes` を逆引きして自動バインドします。

### 2.3 32-bit ↔ 64-bit Win32 ハンドル互換

Windows x64 の公式 32-bit 相互運用仕様により、`HWND` / `HDC` / `HBITMAP` / `HBRUSH` / `HPEN` / `HFONT` / `HRGN` / `HPALETTE` / `HMENU` / `HICON` / `HCURSOR` などの USER32 / GDI32 ハンドルは下位 32-bit に収まる符号拡張値として扱えます。

- ホスト → ゲスト: `static_cast<uint32_t>(reinterpret_cast<uintptr_t>(h))`
- ゲスト → ホスト: `reinterpret_cast<T>(static_cast<intptr_t>(static_cast<int32_t>(h)))`
- `MAKEINTRESOURCEW`: 上位 16-bit が 0（`va < 0x10000u`）のときは符号拡張せず無符号 16-bit リソース ID として扱う。

---

## 3. GDI `CreateDIBSection` シャドウ同期と CE 描画互換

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

## 4. 32-bit ゲストデータ構造・同期・VFS・ウィンドウモード

- **32-bit インラインマクロ互換 DPA/DSA (`guest_dpa_dsa.{h,cpp}`)**: WinCE の `<commctrl.h>` マクロ（`DPA_GetPtrCount`, `DPA_GetPtrPtr`, `DPA_FastGetPtr`, `DSA_GetItemCount`）は返された `HDPA`/`HDSA` ポインタの先頭 `+0x00`（`count`）と `+0x04`（`items_va`/`data_va`）を直接読みます。ヘッダ（厳密 20 バイト、`static_assert` 検証済み）と配列本体の両方を `GuestHeap` 上に確保し、`COREDLL.dll` と `commctrl.dll` の両方に登録することでマクロ互換性を保証しています。
- **20 バイト WinCE `CRITICAL_SECTION`**: WinCE の `CRITICAL_SECTION` は 20 バイト（ホスト 64-bit は 40 バイト）のため、ゲストアドレスをキーにホスト `CRITICAL_SECTION` へ写像し、`EnterCriticalSection` / `TryEnterCriticalSection` は内部ミューテックス解放後に待機します。
- **TLS 予約スロットと `SetLastError`**: WinCE CRT 予約スロット `0..3` を事前確保し、`TlsGetValue` は成功時に `SetLastError(0)` を実行して実 CE 6.0 仕様と一致させています。
- **レジストリ `HKLM` VirtualStore**: `HKEY_LOCAL_MACHINE` への書き込みで `ERROR_ACCESS_DENIED` が発生した場合、`HKCU\Software\WCECL\VirtualStore\HKLM` へ自動フォールバックし、読み取り・列挙時は VirtualStore 優先でネイティブ `HKLM` とマージします。
- **ウィンドウ化・仮想画面サイズ (`common/wce_window_mode.h` 共有)**: `--windowed` / `--no-windowed` / `--screen-size WxH`（`qvga`, `wvga` 等のプリセット対応）および `WCECL_FORCE_WINDOWED` / `WCECL_SCREEN_SIZE` 環境変数を ARMNT 版と同一契約で解釈します。`--screen-size` 未指定時はホスト実解像度を返し、指定時のみ `GetSystemMetrics` / `GetDeviceCaps` / `SPI_GETWORKAREA` / `SHSipInfo` を仮想解像度へ切り替えます。

---

## 5. ARMNT バックエンドとの共通化境界

過剰な抽象化（`IGuestBackend` のような仮想インターフェース乱立）による性能低下・保守性悪化を避けるため、以下の方針でコード共有境界を明確に分離しています：

- **`common/` で共有するもの**: 定数テーブル（CE パレット、OS バージョン既定値）、純粋変換アルゴリズム（DIB 2bpp/パレット変換、ARM soft-float 演算、GAPI 変換、`.pdata` 解析）、設定／VFS パス解決規則（`wce_window_mode.h`, `wcecl.ini`）、32/64-bit 共通のホスト OS 処理。
- **各バックエンドで分離維持するもの**: ARMNT 固有の RunPE 注入・A32 veneer・VEH/SEH 機械語ブリッジと、x64 固有の `GuestMemory` / `GuestCpu` / `GuestLoader` / `abi_marshal.h` / `ActiveMessageFrame` / `DibShadow`。

---

## 6. テストおよび GitHub Actions CI パイプライン

[.github/workflows/x64-ci.yml](../../.github/workflows/x64-ci.yml) が毎プッシュ・毎 PR で以下の 2 段階検証を自動実行します：

1. **`build-ce-diff-probe` (`ubuntu-latest`)**:
   - `x64/tests/test_gen_x64_exports.py`（18 仮想 DLL / 3,556 エクスポート生成検証）
   - ARMNT 全ターゲットビルド（`make -j4`）・回帰テスト（`make test`）・`api_audit.py --stub-candidates --strict-reference --check-report`
   - 実 WinCE ARMv4 (`Machine=0x01C0`) 差分プローブ `ce_diff_probe.exe` + `ce_diff_helper.dll` を `llvm-mingw` でビルドしアーティファクト化
2. **`build-and-test-x64` (`windows-latest`)**:
   - MSVC x64 + Ninja で `wcecl_x64.exe` および全テストを `/W4` でビルド
   - 全 CTest スイート（`loader_hle`, `sync_core`, `runtime_core`, `abi_marshal`, `gui_reentry`, `guest_dpa_dsa`, `guest_heap`, `guest_rsrc`, `dynarmic_smoke`, `m1_guest_e2e`, `gen_x64_exports`）を実行
   - 上記ジョブで生成した実 WinCE ARMv4 `ce_diff_probe.exe` を `wcecl_x64.exe` 上で実行し、全 12 グループ（133 ケース）を実 CE 6.0 ベースライン（`tests/ce_diff/baselines/navi_ce6.jsonl`）＋ [compatibility/diff_allowlist.json](../../compatibility/diff_allowlist.json) と自動比較（`MISMATCH=0, MISSING=0, EXTRA=0` をゲート条件）
