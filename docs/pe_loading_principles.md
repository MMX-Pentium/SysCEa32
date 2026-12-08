# Windows CE ARM PE 読み込み・ネイティブ実行の基本原理

本ドキュメントでは、**WCECL-and-PELauncher-for-ARMNT** が「CPU エミュレーションやバイナリ変換を使わずに」どのように未改変の Windows CE ARM アプリケーションを Windows 10/11 on ARM（**SysArm32 / ARMNT**）上でネイティブ実行しているのか、その基本原理を順を追って解説します。

---

## 1. なぜそのまま起動できないのか（WinCE ARM vs Desktop ARMNT）

Windows on ARM64 の **SysArm32** サブシステムは 32-bit ARM コードをハードウェア（EL0 ユーザーモード）で直接実行できますが、OS ローダー（`ntdll`）および ARMNT ABI は **Windows CE ARM (`ARMv4` / `ARMv4I`)** と以下の点で異なります。

| 項目 | Windows CE ARM (対象アプリ) | Windows ARMNT / SysArm32 (ホスト) | プロジェクトでの解決策 |
|---|---|---|---|
| PE `Machine` | `0x01C0` (ARM) / `0x01C2` (ARMv4I/Thumb) | `0x01C4` (ARMNT) 以外は `ntdll` / カーネルが拒否 | `PatchWcePe32Image` / `WceTransformWinCeDllPe` で `0x01C4` へ変換 |
| PE `Subsystem` / Ver | `9` (`WINDOWS_CE_GUI`), `OSVer`/`SubsysVer` < 6.0 | `2` (`WINDOWS_GUI`), DLL の `SEC_IMAGE` 検証は `>= 6.0` + `DYNAMIC_BASE` + `NX_COMPAT` 必須 | ヘッダ・特性フラグを ARMNT 適合値へパッチ |
| 例外テーブル (`.pdata`) | WinCE 固有 8-byte `{begin, end}` 配列 | ARMNT 形式 `.pdata`/`.xdata`（未変換だと例外ディスパッチで破損） | インメモリ／永続ストアから `ExceptionDirectory` をクリア |
| 実行命令セット (ISA) | EXE エントリや関数は **A32 (ARM)**（`bit0 == 0`）が多い | ユーザーモード ABI・コンパイラ生成コード・`DllMain` 呼び出しが **Thumb-2**（`bit0 == 1`） | エントリ／`DllMain` トランポリン ＋ 全 DLL エクスポートに **12 バイト A32 veneer** を付与 |
| スタックアライメント (`SP`) | ARMv4 (`0x01C0`) は 4 バイト境界保証のみ | ARMNT 側 NEON 64-bit メモリ命令は **8 バイト境界 `SP`** を要求（`0x80000002`） | 全 16 シム DLL を `-mstackrealign` でビルドし、キャッシュ共通部から `libc++` `to_wstring`/`<sstream>` を排除 |
| 廃止命令・カーネル領域 | `SWP`/`SWPB`（ARMv8 で廃止）、`MRC p15`、KData (`0xFFFFC800`)、終了トラップ `0xF000F7F8` | ハードウェア例外 `0xC000001D` / `0xC0000005` が発生 | `COREDLL.dll` の **VEH**（`WceA32VehHandler`）で命令エミュレーション |
| 固定ロードアドレス | 多くの EXE が `RELOCS_STRIPPED=1` で `ImageBase=0x00010000` 固定 | ASLR により低位アドレスが埋まっていると配置失敗 (`487`) | `pelauncher_stub.exe` を `0x10000000` に置き、衝突時は最大 12 回リトライ |
| PE フォーマット互換 | UPX 圧縮 EXE の空 IAT（ILT のみ有効）、拡張子なし `COREDLL`、Desktop 同名システム DLL（7 種）との名前衝突 | ntdll / 解決診断で不整合 | 空 IAT 補完（`FixWceEmptyIat`）、7 DLL（`shcore`/`iphlpapi`/`wininet`/`shlwapi`/`ole32`/`oleaut32`/`urlmon`）の等長インプレース書換 |

---

## 2. 起動・PE ロード全体シーケンス（RunPE Process Hollowing）

Windows カーネルに直接 `CreateProcessW` で WinCE EXE を渡してもイメージ検証で拒否されるため、`pelauncher`（[loader.cpp](../pelauncher/pelauncher/loader.cpp)）は **RunPE（プロセスホロウイング）** と **2 層永続 DLL キャッシュ** を組み合わせてプロセスを起動します。

```mermaid
sequenceDiagram
    participant L as "pelauncher / pelauncher_cli"
    participant C as "Persistent DLL Cache (store + apps/gen)"
    participant S as "Suspended pelauncher_stub.exe"
    participant N as "Windows ARMNT ntdll"
    participant W as "WCECL (COREDLL/wceshc/...) + App"

    L->>L: "PE読み込み・CLR(.NET CF)/非ARM早期拒否 (R5)"
    L->>L: "メモリ上でEXEパッチ (0x01C4, Subsys=2, .pdata消去, 空IAT補完, 7 DLL衝突書換)"
    L->>C: "store参照/変換 + hardlinkでapps/gen生成 + stub複製 (0 DLL時は省略)"
    L->>S: "CreateProcessW(CREATE_SUSPENDED, WCECL_*環境変数)"
    S-->>L: "0x10000空き確認 (RELOCS_STRIPPED=1時 最大12回リトライ R6)"
    L->>S: "WriteProcessMemory(EXE) + PEB32/PEB64 ImageBase更新"
    L->>S: "PrepareWceEntryTrampoline配置 + R0にトランポリン設定"
    L->>S: "ResumeThread"
    S->>N: "COREDLL / wceshc / パッチ済みWinCE DLL群をロード"
    N->>W: "A32 DllMainトランポリン経由で初期化 -> WinCE Entryトランポリン"
    W->>W: "WinMain(hInst, 0, lpCmdLine, 1) -> 12-byte A32 Veneer経由でWCECL実行"
```

### 2.1 早期フォーマット検証（R5 / [pe_image.cpp](../pelauncher/pelauncher/pe_image.cpp)）
`RunPortableExecutable`（[loader.cpp](../pelauncher/pelauncher/loader.cpp)）はセクション展開・プロセス生成前に PE ヘッダを検証します。
- `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`（CLR ヘッダ）が存在する場合は **`.NET / .NET Compact Framework` アセンブリ**と判定し、`ERROR_NOT_SUPPORTED` を返して即座に中断します。
- ARMNT 環境で `is64` または `Machine` が `0x01C0` / `0x01C2` / `0x01C4` 以外の場合も `ERROR_IMAGE_MACHINE_TYPE_MISMATCH` を返します。

### 2.2 メモリ上での EXE 変換 (`PatchWcePe32Image` / [pe_image.cpp](../pelauncher/pelauncher/pe_image.cpp))
元ファイルを一切改変せず、ローカルバッファ上の展開イメージに対して以下を実施します。
1. `FileHeader.Machine` を `0x01C0` / `0x01C2` → `0x01C4` (`IMAGE_FILE_MACHINE_ARMNT`) へ変更。
2. `OptionalHeader.Subsystem` を `9` (`WINDOWS_CE_GUI`) → `2` (`WINDOWS_GUI`) へ変更。
3. `DllCharacteristics` から `GUARD_CF` と `DYNAMIC_BASE` をクリアし、`MajorSubsystemVersion >= 4` を保証。
4. `IMAGE_DIRECTORY_ENTRY_EXCEPTION`（WinCE 8-byte `.pdata`）と `IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT` をゼロクリア。
5. 各 `IMAGE_IMPORT_DESCRIPTOR` について：
   - Desktop 同名システム DLL との衝突を避けるため、`shcore`→`wceshc`、`iphlpapi`→`wceiphlp`、`wininet`→`wceinet`、`shlwapi`→`wceshlw`、`ole32`→`wce32`、`oleaut32`→`wceoleau`、`urlmon`→`wceurl`（`.dll` 付き／なし両方）を等長インプレース書き換え。
   - `OriginalFirstThunk`（ILT）がある場合の古い `TimeDateStamp` / `ForwarderChain` をゼロクリア。
6. `FixWceEmptyIat`: UPX 等で圧縮解除前に `FirstThunk` (IAT) が全ゼロになっている PE に対し、ILT の値を IAT へコピーして事前シードする。

### 2.3 同梱 WinCE DLL の再帰的事前パッチと `.wce_tr` トランポリン
WinCE アプリは `zlib.dll`, `mfcce300.dll`, `imgdecmp.dll`, `commdlg.dll` などの WinCE ARM DLL を同梱していることがあります。EXE の `FirstThunk` 経由で `ntdll` が静的ロードする段階ではアプリ側のフックが効かないため、共通ヘッダ [common/wce_pe_patcher.h](../common/wce_pe_patcher.h)（`WceTransformWinCeDllPe`）および [common/wce_dll_cache.h](../common/wce_dll_cache.h)（`WceEnsureDllInStore`）を通じて、`PrePatchTargetWceImports`（[wce_staging.cpp](../pelauncher/pelauncher/wce_staging.cpp)）と実行時 `LoadLibraryW` 側の `WcePatchWinCeDllToCache`（[wce_path.cpp](../wcecl/COREDLL/wce_path.cpp)）がバイト単位で同一の事前・動的変換を行います。

- **組み込みシムの保護**: 全 16 個の組み込みシム（`COREDLL`, `commctrl`, `aygshell`, `gx`, `ws2`, `winsock`, `toolhelp`, `ceshell`, `cellcore`, `wceshc`/`shcore`, `wceiphlp`/`iphlpapi`, `wceinet`/`wininet`, `wceshlw`/`shlwapi`, `wce32`/`ole32`, `wceoleau`/`oleaut32`, `wceurl`/`urlmon`）はシャドウ変換対象から除外し、常に WCECL のネイティブ ARMNT 版を使用します。
- **ARMNT カーネル `SEC_IMAGE` 要件**: DLL は OS がディスクから `SEC_IMAGE` として直接マップするため、EXE よりも厳格な条件を満たす必要があります。
  - `Machine = 0x01C4`、`Subsystem = 2`
  - `MajorOperatingSystemVersion >= 6`、`MajorSubsystemVersion >= 6`
  - `DllCharacteristics` に `DYNAMIC_BASE (0x0040)` と `NX_COMPAT (0x0100)` を設定
  - `Exception` / `BoundImport` / `Security` ディレクトリと `CheckSum` をクリア
- **Thumb-2 → A32 `DllMain` トランポリン**: ARMNT の `ntdll` は `AddressOfEntryPoint` に従って Thumb-2（`bit0=1`）で `DllMain` を呼ぼうとしますが、WinCE DLL の `DllMain` は A32（`bit0=0`）であり、さらに ARMv4 命令 `mov pc, lr`（インターワークなし）で復帰します。直接 `BLX` するとクラッシュまたはモード不整合を起こすため、以下の **32 バイト PIC トランポリン**を注入して `AddressOfEntryPoint = trampRva | 1` に差し替えます：
  ```asm
  ; Thumb-2 エントリ (bit0=1) -> A32 DllMain 呼び出し -> Thumb-2 復帰
  bx    pc               ; 0x4778 (Thumb -> A32)
  nop                    ; 0x46C0
  push  {r4, lr}         ; 0xE92D4010
  ldr   r4, [pc, #12]    ; 0xE59F400C (+0x1C の相対オフセット読込)
  add   r4, pc, r4       ; 0xE08F4004 (A32 本体の絶対アドレス算出)
  blx   r4               ; 0xE12FFF34 (A32 LR bit0=0 で DllMain を実行 -> mov pc, lr が安全に動く)
  pop   {r4, lr}         ; 0xE8BD4010
  bx    lr               ; 0xE12FFF1E (bit0=1 の LR で ntdll/Thumb-2 へ復帰)
  .long relDelta         ; origEntryRva - (trampRva + 0x14)
  ```
- **3 段階配置戦略**: トランポリンの配置先は (1) エントリセクション末尾の未使用スラック → (2) 他実行セクション末尾のスラック → (3) スラックが 32B 未満のタイトな DLL に対しては新セクション `.wce_tr` を末尾に追加（ヘッダの空きが 40B 未満なら全セクションと `DebugDirectory.PointerToRawData` をファイルアライン単位でシフト）します。
- **Shadow Stub 配置と 2 層永続キャッシュ**: 変換済み静的 DLL 群がある場合、`store\` に保持された変換済み DLL と `pelauncher_stub.exe` をアプリ別世代ディレクトリ `apps\<appKey>\gen\<genKey>\` へハードリンク（必要時コピー）で不変ステージングして起動することで、`ntdll` の DLL 検索最優先順（アプリケーションディレクトリ）を変換済み DLL 群へ向けつつ、再変換と再配置を省略します（実行時の動的 `LoadLibraryW` はプロセス専用 `%TEMP%\WCECL_dyn_*` に隔離配置）。キャッシュ構造の詳細は [全体設計アーキテクチャ](architecture.md) 4.3 節を参照してください。

### 2.4 ホストプロセス生成・WOW64 デュアル PEB・固定アドレス再試行（R6）
1. `pelauncher_stub.exe`（[Makefile](../Makefile) で `--image-base 0x10000000` にリンク済み）を `CREATE_SUSPENDED` で起動します。
2. `NtQueryInformationProcess(ProcessBasicInformation)` で `PEB32` を取得し、さらに SysArm32 (WOW64) 特有の **`PEB64 = PEB32 - 0x1000`** 上の 64-bit `ImageBaseAddress` (`+0x10`) も検出・記録します。
3. ターゲットの希望ベースがスタブ領域と重なる場合のみ `NtUnmapViewOfSection` を実行します（非衝突時にアンマップすると `PEB64` やシステムローダーが参照不能になるリスクを避けるため）。
4. **`RELOCS_STRIPPED=1`（再配置不可）の場合のリトライループ（R6）**: Windows 11 ARMNT の ASLR により、まれに低位領域 `0x00010000` 付近にヒープや PEB 等が置かれ `VirtualAllocEx` がエラー `487` で失敗します。再配置情報がない PE に対しては、`CheckRemoteRangeFree` で連続空き領域を確認し、不備があれば子プロセスを終了（`--debug` 時は `DebugActiveProcessStop` を先に実行）して **最大 12 回**子プロセスを再生成します。
5. イメージ書き込み後、`VirtualProtectEx(..., PAGE_EXECUTE_READWRITE)`（読取専用セクション `.rdata` 内に配置されがちな WinCE IAT を `ntdll` が解決できるよう書換可能化）、`FlushInstructionCache`、`PEB32` / `PEB64` の `ImageBaseAddress` 更新を実施します。

### 2.5 WinCE エントリトランポリン (`PrepareWceEntryTrampoline`)
ARMNT のスレッド開始サンクは `ENTRY_REG (R0)` を引数なしスレッドエントリとして呼び出しますが、WinCE の標準エントリは `int WINAPI WinMain(HINSTANCE, HINSTANCE, LPWSTR, int)`（4 引数）を期待します。`PrepareWceEntryTrampoline` は子プロセスに 1 ページの実行可能トランポリンを確保し、以下を実行します：
- `LoadLibraryW(L"COREDLL.dll")` + `GetProcAddress("WceclInitAudioSession")` を解決・実行し、過去起動時のスタブ音声セッションのミュート／ゼロ音量をリセット（Issue #54/#56、失敗時はスキップして続行）
- `r0 = remoteBase` (`hInstance`), `r1 = 0`, `r2 = trampBase + 0x100` (`lpCmdLine` 文字列), `r3 = 1` (`SW_SHOWNORMAL`) をセット
- `blx r4` で `remoteBase + entryRVA`（A32 `bit0=0` でも Thumb `bit0=1` でも自動判定）を呼び出し
- 復帰値 `r0` を使って `kernel32!ExitProcess(r0)` を呼び出し、バックグラウンドスレッド残留を防止

---

## 3. A32 ↔ Thumb-2 インターワーキングと 12 バイト A32 Veneer

WinCE ARMv4 (`Machine=0x01C0`) バイナリの多くは、DLL の IAT 経由呼び出しに ARMv4 命令列：
```asm
mov lr, pc
mov pc, rN     ; ALUWritePC (ARMv7-A では Thumb へ切り替わらず bit0 を落として A32 として実行する!)
```
を使用します。一方、`llvm-mingw` でビルドされた ARMNT シム DLL の本体コードは Thumb-2（アドレスの `bit0 == 1`）です。そのため、DLL が Thumb-2 アドレスをそのままエクスポートすると、`mov pc, rN` 呼び出し側が先頭命令を A32 として誤解釈し即クラッシュします。

これを解決するため、[scripts/gen_coredll_def.py](../scripts/gen_coredll_def.py)（`--a32-veneers`）は全 16 のシム DLL の**コードエクスポートすべて**に対して、以下の 12 バイト A32 veneer（`.p2align 2`、`DATA` 指定でエクスポートすることにより LLD が `bit0=1` を立てないようにする）を自動生成します。

```asm
__a32v_N:
    .long 0xE59FC000    ; A32: ldr r12, [pc, #0]  -> 本体の Thumb-2 アドレス (bit0=1) を読込
    .long 0xE12FFF1C    ; A32: bx  r12            -> Thumb-2 本体へモード切替ジャンプ
    .long <target>      ; ベース再配置対象 (.long)
```

- **ARMv4 呼び出し側 (`mov lr, pc; mov pc, rN`)**: `bit0=0` の A32 veneer へ入り、`bx r12` で Thumb-2 本体へ遷移。本体終了時の `bx lr` は A32 の `lr`（`bit0=0`）を見て正しく A32 へ戻る。
- **ARMv4I / ARMNT 呼び出し側 (`blx rN`)**: `blx` は `bit0=0` を見て正しく A32 veneer へ遷移し、Thumb-2 本体実行後、`blx` が保存した元の `lr` へ正しく戻る。
- **注意**: `_HUGE` や `?nothrow@std@@3Unothrow_t@1@B` のような `DATA` エクスポートには veneer を被せず生シンボルをそのまま公開します。全コードエクスポートの EAT RVA が偶数（`odd_bit0 == 0`）であることはビルド監査の必須不変条件です。

---

## 4. ランタイム VEH（Vectored Exception Handler）による A32 命令補完

`COREDLL.dll` 初期化時に登録される `WceA32VehHandler`（[wcecl/COREDLL/a32_veh_wcecl.cpp](../wcecl/COREDLL/a32_veh_wcecl.cpp)）は、**A32 モード（`CPSR.T == 0`）** かつ ARM コンディションコードが真（`WceA32ConditionPassed` が真、偽なら無条件スキップのみ）の命令で発生した例外を処理します。

### 復帰契約（A32 必須ルール）
命令エミュレーション完了時は、Thumb へ誤遷移しないよう必ず以下の形で復帰します：
```cpp
context->Pc   = (context->Pc & ~1u) + 4u; // bit0 は必ず 0
context->Cpsr &= ~0x20u;                  // T ビットを必ずクリア
return EXCEPTION_CONTINUE_EXECUTION;
```

### 処理対象の 4 種類のトラップ・命令

| 例外コード / トラップアドレス | 発生原因 | 処理内容 (`a32_veh_wcecl.cpp`) |
|---|---|---|
| `0xC000001D` (`ILLEGAL_INSTRUCTION`) | `SWP` / `SWPB` (`(insn & 0x0FB00FF0) == 0x01000090`) | ARMv8 ユーザー空間で廃止されたアトミック交換を、`InterlockedExchange` / バイト CAS でロックエミュレーション。 |
| `0xC000001D` (`ILLEGAL_INSTRUCTION`) | `MRC p15, 0, Rd, c0, c0, 0` (`(insn & 0x0FFF0FFF) == 0x0E100F10`, `Rd != 15`) | CPU ID (MIDR) 読み取りに対し汎用互換値 **`0x41129200` (ARM920T)** を `Rd` にセットし、アプリの汎用ソフトウェアパスを選択させる（R7）。 |
| `0xC0000005` (`ACCESS_VIOLATION`, exec) | `0xF000F7F8` へのジャンプ | WinCE ARM CRT の `exit()` 等が呼ぶ終了 PSL トラップ（`TerminateProcess(hProc, exitCode)`）。`R0 == 0x42`（カレントプロセス擬似ハンドル）なら即 `ExitProcess(R1)` を実行。 |
| `0xC0000005` (`ACCESS_VIOLATION`, read/write) | `KDataStruct` (`0xFFFFC800`..`0xFFFFCFFF`) アクセス | スレッド固有 TLS 配列ポインタ (`+0x00`, `TlsCall` `@14`/`@15` と共有の 64 スロット構造体 `WceThreadTlsNode`) や仮想 KData ページ（TID/PID 等含む）への `LDR`/`STR`/`LDRB`/`STRB`/`LDRH`/`STRH`/`LDRD`/`STRD`/`LDM`/`STM`（即値／レジスタ／ポスト・プリインデックス含む）をデコード・エミュレーション。 |
