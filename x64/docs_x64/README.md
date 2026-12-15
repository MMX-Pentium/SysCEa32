# SysCEa32 — Windows x64 Backend Documentation (`docs_x64`)

通常の **Windows 10 / 11 x64（AMD64）** 上で、未改変の **Windows CE ARM (`ARMv4` / `ARMv4I`)** アプリケーションを実行するための x64 プロジェクト **SysCEa32**（GUI ランチャー `SysCEa32.exe` ＋ CLI ランタイム `wcecl_x64.exe`）の基本原理・設計アーキテクチャ・利用ガイドの公開ドキュメントです。

Windows on ARM（SysArm32 / ARMNT）向けのネイティブ実行ドキュメントについては [docs/README.md](../../docs/README.md) を参照してください。

---

## ドキュメント一覧

| ドキュメント | 内容 |
|---|---|
| [Windows x64 上での WinCE ARM 実行の基本原理](execution_principles.md) | なぜ x64 版（SysCEa32）ではユーザーモード JIT + HLE モデルを採るのか、4 GiB ゲスト仮想アドレス空間と 8 MiB ソフトウェアページテーブル、`Dynarmic` (`ArchVersion::v4T`) の非再入 `SVC → HaltExecution → HLE → CallGuest` 実行モデル、`SWP`/`SWPB` アトミックエミュレーション、コプロセッサフォールバック（CP15 / WMMX プローブ）と WinCE ARM32 `.pdata` SEH 例外ディスパッチ、WinCE 非 NX 実行セマンティクス＆Slot-1 正規化、スレッドローカル `KDataStruct` (`0xFFFFC800`) と PSL カーネルトラップ、WinCE MSVC ARM の 4 バイトフラットスロット ABI、ゲスト PE32 ローダと 18 仮想 DLL テーブルの仕組みを詳解します。 |
| [SysCEa32 全体設計アーキテクチャ](architecture_x64.md) | システム全体構成、クラシック Win32 GUI ランチャー（`SysCEa32.exe`）と CLI ランタイム（`wcecl_x64.exe`）の連携、`x64/src/` 各モジュールの責務、`abi_marshal.h` による 32-bit ↔ 64-bit マーシャリング、完全ロックフリーな `WceHostWndProc` / `WceHostDlgProc` / `WceHostTimerProc` 再入機構とコモンコントロール双方向転送、`CreateDIBSection` ゲストシャドウバッファ双方向同期・2bpp DIB エミュレーション、32-bit インラインマクロ互換 `GuestDpa`/`GuestDsa`、同期・VFS・`HKLM` VirtualStore、ARMNT バックエンドとの共有境界 (`common/`)、ビルドおよび 38 CTest + 133 ケース差分 CI パイプラインを解説します。 |

---

## ARMNT バックエンドと SysCEa32（x64 バックエンド）の位置付け

本リポジトリは、同一の WinCE ARM バイナリを 2 つの異なるホストアーキテクチャで動かす **マルチバックエンド構成** を採用しています。

| 観点 | ARMNT バックエンド (`pelauncher/` + `wcecl/`) | SysCEa32 / x64 バックエンド (`x64/`) |
|---|---|---|
| 対象ホスト | Windows on ARM (SysArm32 / ARMNT)、ネイティブ ARM32 Windows | 一般の **Windows 10 / 11 x64 (AMD64)** |
| CPU 実行方式 | ハードウェア直接実行（RunPE + PE パッチ + A32 veneer + VEH） | ユーザーモード動的再コンパイラ（`azahar-emu/dynarmic` `ArchVersion::v4T`）＋ `.pdata` SEH 仮想アンワインド |
| 実行ファイル構成 | `pelauncher.exe` + 18 個のネイティブ ARMNT シム DLL（`COREDLL.dll` 等） | クラシック Win32 GUI ランチャー **`SysCEa32.exe`** ＋ 単一 CLI ランタイム **`wcecl_x64.exe`**（18 仮想 DLL 内蔵） |
| ポインタ幅の差 | 32-bit ↔ 32-bit（構造体・ポインタを直接共有） | **32-bit ゲスト ↔ 64-bit ホスト**（明示マーシャリング・シャドウバッファ同期） |
| 既存バイナリの扱い | インメモリ／キャッシュ上で PE ヘッダを `0x01C4` へ変換 | **未改変の PE32 (`0x01C0` / `0x01C2`) をそのままゲスト空間へロード** |
| 互換性検証 | 実 CE 6.0 ベースラインとの差分テスト (`ce_diff_probe.exe`) | 同一 `ce_diff_probe.exe` 全 12 グループ（133 ケース）＋全 38 CTest を `windows-latest` CI で毎コミット検証 |

---

## クイックスタート（ビルドと実行）

### 必要環境

- Windows 10 / 11 x64
- Visual Studio 2022 / 2026（Desktop development with C++、MSVC x64）
- CMake 3.24+ / Ninja / Python 3.10+ / Git（初回ビルド時にヘッダオンリー Boost 1.87.0 と `azahar-emu/dynarmic` を自動取得）

### ビルドとテスト

```powershell
# ビルドのみ（x64/build/SysCEa32.exe と x64/build/wcecl_x64.exe を生成）
.\x64\build.ps1

# ビルド + 全 38 CTest 実行（ce_diff_probe.exe があれば全 12 グループ差分検証も実行）
.\x64\build.ps1 -Test
```

### GUI ランチャー（`SysCEa32.exe`）での実行

`x64\build\SysCEa32.exe` を起動すると、クラシックな Win32 API フォームが開きます（対象 `.exe` のドラッグ＆ドロップや `SysCEa32.exe <guest.exe>` による初期入力にも対応）。

- **Target WinCE ARM Executable**: 実行ファイル選択（`Browse...` / Drag & Drop）、ゲストコマンドライン引数、作業ディレクトリ（未指定時は対象 `.exe` のフォルダ）
- **Display & Window Options**:
  - `Force windowed mode (--windowed)` / `Disable windowed mode (--no-windowed)`
  - `Virtual screen size (--screen-size)`（`240x320` / `320x240` / `320x480` / `480x640` / `640x480` / `800x480` / `480x800` / `800x600` プリセットまたは任意の `<W>x<H>`）
  - `Enable High DPI (--high-dpi)`（プロセス DPI 対応 `PerMonitorV2` 有効化）
- **Compatibility & Diagnostics**:
  - `Verbose output (--verbose)`
  - `Trace unimplemented APIs (--trace-unimpl)`
  - `Trace all HLE calls (WCECL_TRACE_CALLS=1)`
  - `Platform type (WCECL_PLATFORM_TYPE)`（`PocketPC` / `WinCE` / `Smartphone` / `HPC` 等）
  - `Keep launcher open after launch`（オフ時は `wcecl_x64.exe` を独立起動してランチャーを終了）
- **Command Preview & Runtime Output**: 実際に発行されるコマンドラインと環境変数のリアルタイムプレビュー、`wcecl_x64.exe` の標準出力／標準エラーのリアルタイムログ表示、`Terminate` による終了制御。

> **注意**: `SysCEa32.exe` は同一フォルダにある `wcecl_x64.exe` を子プロセスとして起動します。配布・移動する際は両ファイルを同じディレクトリに配置してください。

### CLI（`wcecl_x64.exe`）での直接実行

```powershell
# 基本実行
.\x64\build\wcecl_x64.exe "C:\path\to\WinCEApp.exe"

# ウィンドウ化 + 仮想画面サイズ 800x480 + 高 DPI + 未実装 API 診断ログ付き
.\x64\build\wcecl_x64.exe --verbose --windowed --screen-size 800x480 --high-dpi "C:\path\to\WinCEApp.exe"
```

---

## 対象範囲とライセンス

- **対象**: ネイティブ Windows CE ARM (`Machine=0x01C0` / `0x01C2`, `Subsystem=9`) の PE32 実行ファイルおよび同梱 WinCE ARM DLL（UPX 等の自己展開パック済みバイナリを含む）。
- **対象外**: `.NET Compact Framework` (`ILONLY` CLR) アセンブリ、カーネルモードドライバ・物理ハードウェアレジスタ直叩きバイナリ。
- **ライセンス**: SysCEa32（WCECL x64 ランタイムおよび GUI ランチャー）本体は MIT ライセンス、JIT エンジンとして利用する `azahar-emu/dynarmic` は 0BSD ライセンス、Boost ヘッダは BSL-1.0 ライセンスです。詳細はリポジトリ直下の [THIRD_PARTY_LICENSES.md](../../THIRD_PARTY_LICENSES.md) を参照してください。
