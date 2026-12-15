# Windows x64 上での Windows CE ARM バイナリ実行の基本原理（SysCEa32）

本ドキュメントでは、**SysCEa32（WCECL x64 バックエンド：`SysCEa32.exe` / `wcecl_x64.exe`）** が、ARM CPU を搭載していない通常の **Windows 10 / 11 x64（AMD64）** マシン上で、未改変の **Windows CE ARM (`ARMv4` / `ARMv4I`)** バイナリをどのようにロードし、命令を実行し、Win32 / WinCE API と相互運用しているのか、その基本原理を解説します。

ARMNT（Windows on ARM / SysArm32）ネイティブ実行の原理との対比については [docs/pe_loading_principles.md](../../docs/pe_loading_principles.md) も参照してください。

---

## 1. x64 ホスト特有の技術課題とアプローチ

Windows on ARM（SysArm32）では OS ローダーと CPU が 32-bit ARM 命令を直接実行できましたが、x64 Windows 上で WinCE ARM バイナリを動かすには以下の 4 つの壁を同時に越える必要があります。

| 課題 | Windows CE ARM (ゲスト) | Windows x64 (ホスト) | SysCEa32 での解決策 |
|---|---|---|---|
| 命令セット (ISA) | 32-bit ARMv4 / ARMv4I (A32 + Thumb) | x86-64 (AMD64) | ユーザーモード動的再コンパイラ **`azahar-emu/dynarmic`** (`ArchVersion::v4T`) で ARM/Thumb ブロックを x64 機械語へ JIT 変換 |
| アドレス空間とポインタ幅 | **32-bit**（ポインタ 4 バイト、`ImageBase=0x00010000` 固定、非 NX、Slot-1 エイリアスあり） | **64-bit**（ポインタ 8 バイト、構造体サイズ・アライメントが異なる） | 専用の 4 GiB 仮想予約空間（`GuestMemory`）に 32-bit ゲストを閉じ込め、非 NX コードフェッチ・Slot-1 正規化および API 境界での明示マーシャリングを提供 |
| WinCE 固有命令・例外・カーネル契約 | `SWP`/`SWPB` 不可分命令、CP15/WMMX プローブ、`.pdata` SEH (`__try/__except`)、`KDataStruct` (`0xFFFFC800`)、PSL トラップ (`0xF000xxxx`) | 存在しない（OS カーネルは Win64） | `SWP`/`SWPB` はホスト `InterlockedExchange` へ転送、コプロセッサフォールバック＋`.pdata` 仮想アンワインド SEH、`KDataStruct` と PSL トラップを `GuestCpu` 側で仮想応答 |
| API 呼び出し・GUI 再入 | `COREDLL.dll` 等 18 DLL を序数/名前でインポート、さらに `WndProc` / `DlgProc` / `TimerProc` へ OS からコールバック | 64-bit Win32 API（`USER32`/`GDI32`/`KERNEL32`）はホスト x64 コールバックを要求 | 18 仮想 DLL の各エクスポートに 8 バイト `SVC` スタブを発行し、`HaltExecution` 後に HLE を実行。OS コールバック時はホストプロキシ経由で `GuestCpu::CallGuest()` に安全再入 |

このように、OS カーネル全体をエミュレートするフルシステムエミュレータ（QEMU / Device Emulator）ではなく、**「CPU 命令列だけを JIT 実行し、OS API はホスト Windows x64 のネイティブ Win32 API へ HLE（High-Level Emulation）で橋渡しする」**ことで、ROM イメージ不要・高速起動・ホストのウィンドウ／クリップボード／ファイルシステムとのシームレスな統合を実現しています。

---

## 2. 全体実行シーケンス

```mermaid
sequenceDiagram
    participant GUI as "SysCEa32.exe (Win32 GUI Launcher)"
    participant CLI as "wcecl_x64.exe (main.cpp)"
    participant HLE as "MinimalHle (HLE Runtime)"
    participant LDR as "GuestLoader + GuestMemory"
    participant CPU as "GuestCpu (Dynarmic A32 v4T)"
    participant WIN as "Windows x64 Native API (USER32/GDI32/KERNEL32)"

    opt "GUI ランチャー経由で起動した場合"
        GUI->>CLI: "CreateProcessW(wcecl_x64.exe, flags, env, target.exe) + stdout/stderr パイプ"
    end
    CLI->>HLE: "RunExecutable(guest.exe, cmdline)"
    HLE->>LDR: "PE32 検証 (0x01C0/0x01C2, Subsys=9, CLR拒否)"
    LDR->>LDR: "未改変 PE32 を 32-bit ゲスト空間へ展開・再配置・IAT 解決・.pdata 登録"
    LDR-->>LDR: "18 仮想 DLL の IAT エントリへ 8B SVC スタブ VA を書込"
    HLE->>CPU: "CallGuest(entry_va, {hInst, 0, cmdline_va, 1})"
    loop "非再入 JIT 実行ループ (RunUntilStop)"
        CPU->>CPU: "ARMv4/Thumb ブロックを x64 JIT 実行"
        CPU-->>HLE: "SVC #id -> HaltExecution() で JIT 外へ脱出"
        HLE->>WIN: "32<->64bit 引数・構造体マーシャリング後に Win64 API 呼出"
        opt "WndProc / DlgProc / TimerProc コールバック発生"
            WIN->>HLE: "WceHostWndProc(HWND, msg, wParam, lParam)"
            HLE->>CPU: "ロック解放後に GuestCpu::CallGuest(guest_wndproc, ...)"
            CPU-->>HLE: "0xFEFFFFFC リターンセンチネル到達 -> LRESULT 返却"
            HLE-->>WIN: "LRESULT をホスト USER32 へ返却"
        end
        HLE-->>CPU: "戻り値を r0 (64-bit は r0:r1) に設定して JIT 再開"
    end
    CPU-->>HLE: "0xFEFFFFFC 到達 or 0xF000F7F8 TerminateProcess PSL"
    HLE->>CLI: "終了コードを返却してクリーン終了"
```

---

## 3. 32-bit ゲスト仮想アドレス空間と `GuestMemory`

WinCE ARM アプリの多くは再配置情報を持たず（`RELOCS_STRIPPED=1`）、固定アドレス `0x00010000` に配置される前提でコンパイルされています。また、WinCE 固有のカーネル共有領域や仮想 DLL 領域を衝突なく収容する必要があります。

`GuestMemory`（[x64/src/guest_memory.cpp](../src/guest_memory.cpp)）は起動時にホスト x64 空間上に **連続した 4 GiB のアドレス範囲** を `VirtualAlloc(nullptr, 0x100000000ULL, MEM_RESERVE, PAGE_NOACCESS)` で予約し、ゲストの 32-bit アドレス `va` を `base_ + va` に 1 対 1 写像します（実際に物理メモリを消費するのは `MEM_COMMIT` されたページのみ）。

### 3.1 仮想アドレス空間マップ

```text
0x00000000 - 0x0000FFFF : NULL ガード領域（未マップ、NULL 逆参照を即座に検出）
0x00010000 - 0x3FFFFFFF : ゲスト EXE（既定 0x00010000）、同梱 WinCE DLL、VirtualAlloc / GuestHeap
0x40000000 - 0x6EFFFFFF : スレッドスタック（既定 256 KiB + TLS ページ）、コマンドライン、ファイルマッピングビュー
0x6F000000 - 0x6FFFFFFF : 仮想 DLL データエクスポート領域（_HUGE, _fltused, std::nothrow 等、非実行）
0x7E000000 - 0x7EFFFFFF : 18 仮想システム DLL ベース領域（COREDLL=0x7E000000 等、64 KiB 刻み）
0xF0000000 - 0xF0FFFFFF : WinCE カーネル PSL トラップ領域（0xF000FE50 / 0xF000FEE0 / 0xF000FE98 / 0xF000F7F8）
0xFE000000 - 0xFEFFFBF8 : HLE SVC トランポリン領域（1 エクスポートあたり 8 バイト）
0xFEFFFFFC              : ゲスト関数復帰センチネル（CallGuest が LR に設定）
0xFFFFC000 - 0xFFFFCFFF : KData 特殊ページ（0xFFFFC800 にスレッド別 TLS ベースポインタを仮想返却）
```

### 3.2 8 MiB ソフトウェアページテーブル・自己書き換えコード（SMC）・非 NX 実行

Dynarmic の高速パスと厳密なメモリ保護（`PAGE_READONLY` / `PAGE_READWRITE` / `PAGE_EXECUTE_READ` 等）を両立させるため、`GuestMemory` は全 1,048,576 ページ（4 GiB / 4 KiB）に対する **8 MiB の `page_table_`（各ページへのホストポインタ配列）** を維持しています。

- **高速パス**: 読み書き可能かつ実行キャッシュ済みでないページは `page_table_[page]` に直接ホストポインタを設定し、Dynarmic の JIT コードから単一メモリアクセスで直読／直書できます。
- **自己書き換えコード（UPX 等）の自動検知**: コードフェッチされたページには `executed = true` を立て、`page_table_[page]` を `nullptr` に落とします。以後の書き込みは必ず `GuestMemory::WriteBytes()` を経由し、実行済みページへの書き込みを検出した瞬間に全スレッドの Dynarmic JIT インスタンスに対して `InvalidateCacheRange()` を発行します。これにより、**UPX 圧縮された実 WinCE アプリのオンザフライ展開**も追加設定なしで動作します。
- **WinCE ARMv4/v5 非 NX セマンティクス（ATL/WTL ヒープサンク対応）**: WinCE ARMv4/ARMv5 にはハードウェア NX ビットが存在しないため、ATL/WTL の `CWndProcThunk` などはヒープ（`PAGE_READWRITE`）上の機械語を直接実行します。`GuestCpu` の命令フェッチには `TryReadWinCeCode32()`（仮想データ領域 `0x6F000000..0x6FFFFFFF` を除くコミット済み `kRead` ページを許可）を用い、一方で `IsBadCodePtr` や厳格テスト用の `TryReadCode32()` は `kExec` 要求を維持することで両立しています。
- **WinCE Slot-1 コードアドレス正規化**: WinCE 4.x/5.x の MFC アプリ等は `GetProcessIndexFromID()` で取得したスロット番号（index 0 → Slot 1 = `0x02000000`）を自身の `WndProc` ポインタに OR して `CallWindowProcW` へ渡します。`Invoke()` は `0x02000000..0x03FFFFFF` が未マップで対応する Slot 0（`va & 0x01FFFFFF`）がマップ済みの場合に自動正規化します。
- **特殊領域の隔離**: `KData` ページ（`0xFFFFC000`）、リターンセンチネルページ、PSL 領域は常に `page_table_` を `nullptr` とし、スレッドごとの仮想応答やトラップ判定を保証します。

---

## 4. Dynarmic JIT 実行・非再入 HLE・例外（SEH）モデル

### 4.1 なぜ「非再入 SVC モデル」なのか

Dynarmic の `CallSVC` コールバックは JIT コードの実行コンテキスト内から呼ばれます。もし `CallSVC` の内部から直接 Win32 API（特に `SendMessageW` や `DialogBoxIndirectParamW` のように再帰的にゲストコードを呼び戻す API）や `jit_->Run()` を呼ぶと、**同一 `Dynarmic::A32::Jit` インスタンスへの再入による内部状態破壊**が起こります。

これを根本的に防ぐため、`GuestCpu`（[x64/src/guest_cpu.cpp](../src/guest_cpu.cpp)）は厳格な **非再入ループ設計** を採用しています：

1. ゲストが仮想 DLL のエクスポートを呼び出すと、8 バイトの SVC スタブを実行します：
   ```asm
   svc  #handler_id    ; 0xEF000000 | id
   bx   lr             ; 0xE12FFF1E (ARM / Thumb 両対応で呼出元へ復帰)
   ```
2. `GuestCpu::CallSVC(id)` は **`pending_stop_ = StopReason::Svc; pending_svc_ = id; jit_->HaltExecution();`** だけを行って即座に JIT から脱出します（コールバック内で HLE を一切実行しない）。
3. `GuestCpu::RunUntilStop()` の外側（`jit_->Run()` が完全に復帰した安全な状態）で、登録済み `svc_handler_(*this, id)` を呼び出します。
4. HLE が完了して戻り値を `r0`（64-bit 戻り値は `r0:r1`）へ書き込むと、次のループ反復で `bx lr` から JIT 実行が再開されます。
5. HLE の途中でホスト OS からゲストコールバック（`WceHostWndProc` 等）が飛んだ場合、`jit_->Run()` は既に停止済みであるため、同じスレッドの `GuestCpu::CallGuest()` を安全に何段でもネスト実行できます（`CallGuest` は全レジスタ `r0..r15` と `CPSR` を退避し、`LR = 0xFEFFFFFC` を設定して実行後、センチネル到達で全レジスタを完全復元します）。

### 4.2 `SWP` / `SWPB` アトミック命令・コプロセッサフォールバック・`.pdata` SEH

- **`SWP` / `SWPB` アトミック命令**: ビルド時に [x64/patches/dynarmic_swp_atomic.patch](../patches/dynarmic_swp_atomic.patch) を自動適用し、`SWP` / `SWPB` を必ず `InterpretThisInstruction()` へルーティングしています。`GuestCpu::InterpreterFallback()` は条件コード判定後にホスト x64 の `InterlockedExchange` / `_InterlockedExchange8` で真のアトミック交換を実行します。
- **コプロセッサフォールバック & CP0/CP1 精密トラップ**: 全 16 コプロセッサスロットに `FallbackCoprocessor` を接続し、CP15 Main ID (`MRC p15, 0, Rt, c0, c0, 0`) はベースライン ARMv4T（ARM920T: `0x41129200`）を返却します。その他の未対応コプロセッサ命令はホスト abort させず `UndefinedInstruction` とし、特に XScale WMMX 等の無条件 ARM32 CP0/CP1 プローブは `MemoryReadCode` で `UDF` へ差し替えることでブロック境界ずれなく精密にフォールト PC を捕捉します。
- **WinCE ARM32 `.pdata` SEH 例外ディスパッチ（[x64/src/wce_seh_dispatch.cpp](../src/wce_seh_dispatch.cpp)）**: `UndefinedInstruction` (`0xC000001D`)・`MemoryFault` (`0xC0000005`)・`RaiseException` の発生時、ロード済みモジュールの `.pdata`（`IMAGE_DIRECTORY_ENTRY_EXCEPTION`）を用いて ARM32/Thumb プロローグを逆実行しながら仮想スタックアンワインドを行い、`SCOPE_TABLE` のフィルタ評価・ネストされた `__finally` 実行を経て `__except` ターゲットへ制御を移します。これにより TCPMP 等のハードウェア機能プローブ（`__try / __except` 内の WMMX 命令実行）がそのまま動作します。

### 4.3 Per-Thread `KDataStruct` と WinCE PSL カーネルトラップ

WinCE ARM バイナリは CRT や API ラッパーの内部で、OS カーネルが固定アドレスに配置するデータ構造や関数アドレスを直接参照します。

| アドレス | WinCE での意味 | SysCEa32 での実装 |
|---|---|---|
| `0xFFFFC800` (`KDataStruct + 0x00`) | カレントスレッドの TLS 配列先頭ポインタ（`lpvTls`）。`GetLastError` / `TlsGetValue` / CRT スレッド状態が `ldr r0, [0xFFFFC800]` で直接読む | `GuestCpu::Read()` が `0xFFFFC800..0xFFFFC803` の読取を自スレッド固有の `tls_base_va_` へインターセプト（マルチスレッド間で完全独立） |
| `0xF000FE50` | `SH_WIN32 #108`: `SetKMode` | スレッド内 `kmode_` 状態を交換して `LR` へ復帰 |
| `0xF000FEE0` | `SH_WIN32 #72`: `SetProcPermissions` | スレッド内 `proc_permissions_` 状態を交換して `LR` へ復帰 |
| `0xF000FE98` | `SH_WIN32 #90`: 互換 no-op PSL | `r0 = 0` を返して `LR` へ復帰 |
| `0xF000F7F8` | `SH_CURPROC #2`: WinCE ARM CRT `exit()` が呼ぶ暗黙 `TerminateProcess(0x42, exitCode)` | `r0 == 0x42`（または `0` / `0xFFFFFFFF`）なら終了コード `r1` を設定して `StopReason::ThreadExit` でクリーン終了 |

---

## 5. WinCE MSVC ARM ABI の実測仕様（4 バイトフラットスロット）

x64 上で HLE がゲストの引数を正確に読み取るには、WinCE ARM コンパイラ（eVC3 / eVC4 / VS2005 / VS2008）の実際の呼び出し規約を正確に再現する必要があります。標準の現代 ARM EABI（AAPCS）とは決定的な違いが 1 つあります。

> **重要（実バイナリ 842 本で検証済み）**: WinCE MSVC ARM コンパイラは、**64-bit 引数（`double`, `int64_t`, `uint64_t`）や構造体値渡しに対して 8 バイト境界パディングを入れず、4 バイトのフラットスロットに隙間なく詰めます。**

たとえば第 4 引数が `double`（または `int64_t`）の場合：
- 現代 Clang AAPCS: `r3` をスキップし、`[sp+0..sp+7]` に 8 バイト整列して配置
- **WinCE MSVC ARM**: 下位 32-bit を **`r3`**、上位 32-bit を **`[sp+0]`** に分割配置！

| ABI 項目 | WinCE MSVC ARM の仕様 | `abi_marshal.h` での扱い |
|---|---|---|
| 引数スロット配置 | `r0, r1, r2, r3, [sp+0], [sp+4], ...` の連続 4 バイトスロット列 | テンプレート `BindApi` が引数型に応じてスロット消費数（32-bit=1, 64-bit=2, 構造体=`ceil(size/4)`）を自動計算 |
| 64-bit 戻り値 | `(r0 = 下位 32-bit, r1 = 上位 32-bit)` | `uint64_t` / `int64_t` / `double` 返却時に `r0`・`r1` へ自動分割書込 |
| 4 バイト超の構造体戻り値 (`sret`) | 呼出元が隠しバッファアドレスを `r0` で渡し、関数は戻り時にも同じアドレスを `r0` に返す | 対象 API（例: `GXGetDisplayProperties`）では第 1 引数を出力先ゲスト VA として受け取り同じ VA を返却 |
| スタックアライメント | 呼出元 `SP` は 4 バイト整列のみ保証（`SP % 8 == 4` になり得る） | x64 ホスト側スタックとは完全分離されているため、ARMNT 版のようなアライメント veneer は不要 |

---

## 6. ゲスト PE32 ローディングと 18 仮想 DLL

ARMNT 版では Windows OS の `ntdll` に読ませるため PE ヘッダを `0x01C4` へ変換し、さらに Desktop 同名システム DLL（7 種）との衝突を避けるためバイナリ内の DLL 名を `wce*.dll` へ書き換える必要がありました。

一方、SysCEa32 の `GuestLoader`（[x64/src/guest_loader.cpp](../src/guest_loader.cpp)）は **自前で PE32 を解析・展開する** ため、以下が劇的にシンプルになっています：

1. **未改変 PE32 の直接ロード**: `Machine=0x01C0` / `0x01C2`、`Subsystem=9` のまま、一切ヘッダ書き換えを行わずにセクションをゲストメモリへ配置し、ベース再配置（`IMAGE_REL_BASED_HIGHLOW` 等）、空 IAT（UPX パック EXE の `OriginalFirstThunk` のみ有効なケース）、および `.pdata` 例外テーブルを処理します。
2. **同梱 WinCE ARM DLL の再帰ロード**: ゲスト EXE や DLL が参照するサードパーティ WinCE DLL（`zlib.dll` 等）は再帰的にゲスト空間へロードし、`DllMain(hInst, DLL_PROCESS_ATTACH, 0)` を `GuestCpu::CallGuest()` で実行します。PE エクスポートフォワーダ（`DLL.Symbol` / `DLL.#ord`）にも対応します。
3. **18 仮想システム DLL と 3,556 エクスポートテーブル**: [scripts/gen_x64_exports.py](../../scripts/gen_x64_exports.py) がビルド時に既存の全 18 個の `wcecl/*/Exports.def` から `x64_exports_table.h` を自動生成します。
   - Desktop 側の `ole32.dll` / `wininet.dll` 等とは名前空間が完全に分離されているため、**DLL 名衝突そのものが原理的に発生しません**（`wce*.dll` 互換エイリアスも解決可能）。
   - 未実装エクスポートにも自動的に安全なデフォルトスタブ（`UnimplPolicy::Zero` / `InvalidHandle` / `ErrorCode` / `HResult`）と `UNIMPL dll!symbol` 診断ログ付き SVC スタブが発行されるため、起動時に使用しない API がインポート表にあっても即死せず動作を継続できます。
